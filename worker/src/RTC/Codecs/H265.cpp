#define MS_CLASS "RTC::Codecs::H265"
// #define MS_LOG_DEV_LEVEL 3

#include "RTC/Codecs/H265.hpp"
#include "Logger.hpp"
#include "Utils.hpp"
#include <iostream>
#include <bitset>

namespace RTC
{
	namespace Codecs
	{
		/* Class methods. */
		// helper: write Annex-B start code
		static void WriteStartCode(FILE* f)
		{
			static const uint8_t start_code[4] = { 0x00, 0x00, 0x00, 0x01 };
			fwrite(start_code, 1, 4, f);
		}

		// simple hex dump helper (optional)
		static void DumpHex(const uint8_t* data, size_t len, size_t maxPrint = 32)
		{
			for (size_t i = 0; i < std::min(len, maxPrint); ++i)
				printf("%02X ", data[i]);
			if (len > maxPrint) printf("... ");
			printf("\n");
		}

		// keep a reassembly buffer per SSRC (or per SSRC+timestamp if multiple frames could interleave)
		struct FUReassembly
		{
			std::vector<uint8_t> buffer; // reconstructed NAL payload (without final header)
			bool started{ false };
		};

		static std::unordered_map<uint32_t, FUReassembly> fuMap; // key by SSRC (or SSRC<<32 | timestamp)

		// Call from ProcessRtpPacket
		void HandleRtpForDump(RTC::RtpPacket* packet)
		{
			auto* payload = packet->GetPayload();
			auto payloadLen = packet->GetPayloadLength();
			if (payloadLen < 2){
				std::cout << "Payload length < 2, ignoring" << std::endl;
				return;
			}

			std::cout<<"===================== Size="<<payloadLen<<" ============="<<std::endl;
			for (int i = 0; i < 3; i++) {
				uint8_t byte = payload[i];
				std::bitset<8> bits(byte); // Converts to 8-bit binary
				std::cout << bits << " ";
			}
			std::cout<<"=================================="<<std::endl;

			uint8_t nalType = (payload[0] >> 1) & 0x3F;
			uint32_t ssrc = packet->GetSsrc();
			uint32_t ts   = packet->GetTimestamp();

			// choose key (SSRC only is simplest; if your sender interleaves frames with same SSRC consider ssrc+ts)
			uint64_t key = (uint64_t)ssrc; // or ((uint64_t)ssrc<<32) | ts;

			// make sure file handle is opened elsewhere and is valid
			static FILE* f = fopen("h265_dump.hevc", "ab");
			if (!f) return;

			if (nalType <= 47) // single NAL
			{
				WriteStartCode(f);
				fwrite(payload, 1, payloadLen, f);
			}
			else if (nalType == 48) // AP
			{
				// skip 2-byte payload header
				size_t offset = 2;
				size_t remain = payloadLen - 2;
				while (remain >= 2)
				{
					if (remain < 2) break;
					uint16_t naluSize = (payload[offset] << 8) | payload[offset + 1];
					offset += 2;
					remain -= 2;
					if (remain < naluSize) break;
					WriteStartCode(f);
					fwrite(payload + offset, 1, naluSize, f);
					offset += naluSize;
					remain -= naluSize;
				}
			}
			else if (nalType == 49) // FU
			{
				if (payloadLen < 3) return; // malformed

				uint8_t fuHeader = payload[2];
				bool S = (fuHeader & 0x80) != 0;
				bool E = (fuHeader & 0x40) != 0;
				uint8_t fuType = fuHeader & 0x3F;

				// find or create reassembly buffer
				auto& entry = fuMap[key];

				if (S)
				{
					// Start a new reassembly
					entry.buffer.clear();
					entry.started = true;

					// Reconstruct original 2-byte NAL header
					// WARNING: this reconstruction is the common practical approach; verify with dumps.
					uint8_t nalHeader0 = (payload[0] & 0x81) | (fuType << 1);
					uint8_t nalHeader1 = payload[1]; // keep layerId/TID bits

					entry.buffer.push_back(nalHeader0);
					entry.buffer.push_back(nalHeader1);

					// Append FU payload (skip 3 bytes: payload header (2), FU header (1))
					entry.buffer.insert(entry.buffer.end(), payload + 3, payload + payloadLen);
				}
				else
				{
					if (!entry.started)
					{
						// we received middle/last fragment without start -> drop or try resync
						return;
					}
					// Append FU fragment payload (skip 3 bytes)
					entry.buffer.insert(entry.buffer.end(), payload + 3, payload + payloadLen);
				}

				if (E && entry.started)
				{
					// NAL complete
					WriteStartCode(f);
					fwrite(entry.buffer.data(), 1, entry.buffer.size(), f);

					// clear entry
					entry.buffer.clear();
					entry.started = false;
					fuMap.erase(key);
				}
			}
			else
			{
				// other packet types: ignore or log
				fprintf(stderr, "Unhandled H265 NAL type=%d\n", nalType);
			}

			fflush(f); // ensure bytes are written continuously
		}


		H265::PayloadDescriptor* H265::Parse(
		  const uint8_t* data, size_t len, RTC::RtpPacket::FrameMarking* frameMarking, uint8_t frameMarkingLen)
		{
            // std::cout << "======================= H265::Parse() called ==============================" << std::endl;
			MS_TRACE();


			if (len < 2) // H265 NAL header is 2 bytes minimum
			{
				MS_WARN_DEV("ignoring payload with length < 2");
				std::cout << "Ignoring payload with length < 2" << std::endl;
				return nullptr;
			}

			std::unique_ptr<PayloadDescriptor> payloadDescriptor(new PayloadDescriptor());

			// Read Frame-Marking first (same logic as H264)
			if (frameMarking)
			{
				payloadDescriptor->s   = frameMarking->start;
				payloadDescriptor->e   = frameMarking->end;
				payloadDescriptor->i   = frameMarking->independent;
				payloadDescriptor->d   = frameMarking->discardable;
				payloadDescriptor->b   = frameMarking->base;
				payloadDescriptor->tid = frameMarking->tid;
				payloadDescriptor->hasTid = true;

				if (frameMarkingLen >= 2)
				{
					payloadDescriptor->hasLid = true;
					payloadDescriptor->lid    = frameMarking->lid;
				}
				if (frameMarkingLen == 3)
				{
					payloadDescriptor->hasTl0picidx = true;
					payloadDescriptor->tl0picidx    = frameMarking->tl0picidx;
				}

				if (frameMarking->start && frameMarking->independent)
					payloadDescriptor->isKeyFrame = true;
			}

			// Parse the NALU header manually if frame-marking not present or key frame not detected yet

			if (!frameMarking || !payloadDescriptor->isKeyFrame)
			{
				const uint8_t* nal = data;

                uint8_t forbidden_zero_bit = (nal[0] >> 7) & 0x01;
                if (forbidden_zero_bit != 0)  return nullptr;  // should always be 0
                const uint8_t nalType = (nal[0] >> 1) & 0x3F;

				// std::cout << "[NAL] nalType=" << (int)nalType
				// 			<< " headerBytes=" << std::hex
				// 			<< (int)data[0] << " " << (int)data[1]
				// 			<< std::dec << std::endl;
                   
				
				switch (nalType)
				{
					// Single NAL units (0–47)
					case 32: // VPS_NUT
					case 33: // SPS_NUT
					case 34: // PPS_NUT
					case 19: // IDR_W_RADL
					case 20: // IDR_N_LP
					case 21: // CRA_NUT
					{
						// std::cout << "[NAL] key frame NAL unit detected, nalType=" << (int)nalType << std::endl;
						payloadDescriptor->isKeyFrame = true;
						break;
					}

					// Aggregation Packet (AP, Type = 48)
					case 48:
					{
						size_t offset{ 2 }; // skip the 2-byte header
						len -= 2;
						// std::cout << "[AP] Aggregation Packet detected, case 48" << std::endl;

						while (len >= 4)
						{
							uint16_t naluSize = Utils::Byte::Get2Bytes(data, offset);
							if (len < naluSize + 2) break;

							uint16_t subHeader = (data[offset + 2] << 8) | data[offset + 3];
							uint8_t subType = (subHeader >> 9) & 0x3F;

							if (subType == 32 || subType == 33 || subType == 34 ||
							    subType == 19 || subType == 20 || subType == 21)
							{
								payloadDescriptor->isKeyFrame = true;
								break;
							}

							offset += 2 + naluSize;
							len -= 2 + naluSize;
						}
						break;
					}

					// Fragmentation Unit (FU, Type = 49)
					case 49:
					{
						std::cout << "[FU] Fragmentation Unit detected, case 49" << std::endl;
						if (len < 3)
							break;

						uint8_t fuHeader = data[2];
						bool startBit = (fuHeader & 0x80) != 0;  // bit 7
						uint8_t subType = fuHeader & 0x3F;       // low 6 bits

						if (startBit)
						{
							std::cout << "[FU] start fragment detected, subType=" << (int)subType << std::endl;
							if (subType == 19 || subType == 20 || subType == 21 ||
								subType == 32 || subType == 33 || subType == 34)
							{
								payloadDescriptor->isKeyFrame = true;
							}
						}
						break;
					}

					default:
						break;
				}
			}

			// if(!payloadDescriptor->isKeyFrame){
			// 	std::cout<<"Not a key frame detected in H265::Parse(), overriding manually"<<std::endl;
			// 	payloadDescriptor->isKeyFrame = true;
			// }

            std::cout<<"Processing completed, isKeyFrame="<< payloadDescriptor->isKeyFrame <<std::endl;

			return payloadDescriptor.release();
		}

		void H265::ProcessRtpPacket(RTC::RtpPacket* packet)
		{
			MS_TRACE();

			std::cout << "H265::ProcessRtpPacket() called.........." << std::endl;


			auto payloadType = packet->GetPayloadType();
			std::cout << "[H265::ProcessRtpPacket] ssrc=" << packet->GetSsrc()
              << " seq=" << packet->GetSequenceNumber()
              << " ts=" << packet->GetTimestamp()
              << " payloadType=" << (int)payloadType
              << " payloadLen=" << packet->GetPayloadLength() << std::endl;

			auto* data = packet->GetPayload();
			auto len   = packet->GetPayloadLength();
			RtpPacket::FrameMarking* frameMarking{ nullptr };
			uint8_t frameMarkingLen{ 0 };

			packet->ReadFrameMarking(&frameMarking, frameMarkingLen);

			PayloadDescriptor* payloadDescriptor = H265::Parse(data, len, frameMarking, frameMarkingLen);

			if (!payloadDescriptor)
				return;

			auto* payloadDescriptorHandler = new PayloadDescriptorHandler(payloadDescriptor);
			packet->SetPayloadDescriptorHandler(payloadDescriptorHandler);

			// HandleRtpForDump(packet);
		}

		/* Instance methods. */

		void H265::PayloadDescriptor::Dump() const
		{
			MS_TRACE();

			MS_DUMP("<H265::PayloadDescriptor>");
			MS_DUMP(
			  "  s:%" PRIu8 "|e:%" PRIu8 "|i:%" PRIu8 "|d:%" PRIu8 "|b:%" PRIu8,
			  this->s, this->e, this->i, this->d, this->b);

			if (this->hasTid) MS_DUMP("  tid: %" PRIu8, this->tid);
			if (this->hasLid) MS_DUMP("  lid: %" PRIu8, this->lid);
			if (this->hasTl0picidx) MS_DUMP("  tl0picidx: %" PRIu8, this->tl0picidx);

			MS_DUMP("  isKeyFrame: %s", this->isKeyFrame ? "true" : "false");
			MS_DUMP("</H265::PayloadDescriptor>");
		}

		H265::PayloadDescriptorHandler::PayloadDescriptorHandler(H265::PayloadDescriptor* payloadDescriptor)
		{
			MS_TRACE();
			this->payloadDescriptor.reset(payloadDescriptor);
		}

		bool H265::PayloadDescriptorHandler::Process(
		  RTC::Codecs::EncodingContext* encodingContext, uint8_t* /*data*/, bool& /*marker*/)
		{
			MS_TRACE();

			auto* context = static_cast<RTC::Codecs::H265::EncodingContext*>(encodingContext);

			MS_ASSERT(context->GetTargetTemporalLayer() >= 0, "target temporal layer cannot be -1");

			if (context->GetTemporalLayers() > 1 && !this->payloadDescriptor->hasTid)
				MS_WARN_DEV("stream has >1 temporal layers but no tid field");

			if (this->payloadDescriptor->hasTid &&
			    this->payloadDescriptor->tid > context->GetTargetTemporalLayer())
			{
				return false;
			}
			else if (
			  this->payloadDescriptor->hasTid &&
			  this->payloadDescriptor->tid > context->GetCurrentTemporalLayer() &&
			  !this->payloadDescriptor->b)
			{
				return false;
			}

			if (
			  this->payloadDescriptor->hasTid &&
			  this->payloadDescriptor->tid > context->GetCurrentTemporalLayer())
			{
				context->SetCurrentTemporalLayer(this->payloadDescriptor->tid);
			}
			else if (!this->payloadDescriptor->hasTid)
			{
				context->SetCurrentTemporalLayer(0);
			}

			if (context->GetCurrentTemporalLayer() > context->GetTargetTemporalLayer())
				context->SetCurrentTemporalLayer(context->GetTargetTemporalLayer());

			return true;
		}

		void H265::PayloadDescriptorHandler::Restore(uint8_t* /*data*/)
		{
			MS_TRACE();
		}
	} // namespace Codecs
} // namespace RTC
