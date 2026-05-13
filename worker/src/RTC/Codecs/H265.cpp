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


		H265::PayloadDescriptor* H265::Parse(
		  const uint8_t* data, size_t len, RTC::RtpPacket::FrameMarking* frameMarking, uint8_t frameMarkingLen)
		{
			MS_TRACE();


			if (len < 2) // H265 NAL header is 2 bytes minimum
			{
				MS_WARN_DEV("ignoring payload with length < 2");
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
						payloadDescriptor->isKeyFrame = true;
						break;
					}

					// Aggregation Packet (AP, Type = 48)
					case 48:
					{
						size_t offset{ 2 }; // skip the 2-byte header
						len -= 2;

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
						if (len < 3)
							break;

						uint8_t fuHeader = data[2];
						bool startBit = (fuHeader & 0x80) != 0;  // bit 7
						uint8_t subType = fuHeader & 0x3F;       // low 6 bits

						if (startBit)
						{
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


			return payloadDescriptor.release();
		}

		void H265::ProcessRtpPacket(RTC::RtpPacket* packet)
		{
			MS_TRACE();

			auto payloadType = packet->GetPayloadType();	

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
