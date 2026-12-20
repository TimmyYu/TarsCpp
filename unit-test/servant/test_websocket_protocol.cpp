#include "servant/WebSocketProtocol.h"
#include "gtest/gtest.h"

using namespace tars;

namespace
{

vector<char> maskedFrame(unsigned char opcode, bool fin, const string &payload)
{
    const unsigned char mask[] = {0x12, 0x34, 0x56, 0x78};
    vector<char> frame;
    frame.push_back(static_cast<char>((fin ? 0x80 : 0x00) | opcode));
    frame.push_back(static_cast<char>(0x80 | payload.size()));
    frame.insert(frame.end(), mask, mask + sizeof(mask));
    for (size_t i = 0; i < payload.size(); ++i)
    {
        frame.push_back(payload[i] ^ mask[i % sizeof(mask)]);
    }
    return frame;
}

}

TEST(WebSocketProtocolTest, ParsesOrdinaryMaskedMessage)
{
    TC_NetWorkBuffer in(NULL);
    vector<char> out;
    vector<char> frame = maskedFrame(0x2, true, "payload");
    in.addBuffer(frame);

    EXPECT_EQ(TC_NetWorkBuffer::PACKET_FULL, WebSocketProtocol::parse(in, out));
    EXPECT_EQ(vector<char>({'p', 'a', 'y', 'l', 'o', 'a', 'd'}), out);
    EXPECT_EQ(0u, in.getBufferLength());
}

TEST(WebSocketProtocolTest, ReassemblesFragmentsOutsideWireBuffer)
{
    TC_NetWorkBuffer in(NULL);
    vector<char> out;
    vector<char> first = maskedFrame(0x1, false, "hel");
    in.addBuffer(first);

    EXPECT_EQ(TC_NetWorkBuffer::PACKET_LESS, WebSocketProtocol::parse(in, out));
    EXPECT_EQ(0u, in.getBufferLength());

    vector<char> ping = maskedFrame(0x9, true, "");
    in.addBuffer(ping);
    EXPECT_EQ(TC_NetWorkBuffer::PACKET_LESS, WebSocketProtocol::parse(in, out));
    EXPECT_EQ(0u, in.getBufferLength());

    vector<char> last = maskedFrame(0x0, true, "lo");
    in.addBuffer(last);
    EXPECT_EQ(TC_NetWorkBuffer::PACKET_FULL, WebSocketProtocol::parse(in, out));
    EXPECT_EQ(vector<char>({'h', 'e', 'l', 'l', 'o'}), out);
}

TEST(WebSocketProtocolTest, RejectsOversizedDeclaredFrame)
{
    TC_NetWorkBuffer in(NULL);
    vector<char> out;
    vector<char> header(10, 0);
    header[0] = static_cast<char>(0x82);
    header[1] = static_cast<char>(0xFF);

    uint64_t payloadSize = WebSocketProtocol::iMaxFramePayloadSize + 1;
    for (size_t i = 0; i < 8; ++i)
    {
        header[9 - i] = static_cast<char>(payloadSize & 0xFF);
        payloadSize >>= 8;
    }
    in.addBuffer(header);

    EXPECT_EQ(TC_NetWorkBuffer::PACKET_ERR, WebSocketProtocol::parse(in, out));
}

TEST(WebSocketProtocolTest, RejectsExcessiveFragmentCount)
{
    TC_NetWorkBuffer in(NULL);
    vector<char> out;
    for (size_t i = 0; i < WebSocketProtocol::iMaxFragmentCount; ++i)
    {
        vector<char> frame = maskedFrame(i == 0 ? 0x2 : 0x0, false, "");
        in.addBuffer(frame);
        ASSERT_EQ(TC_NetWorkBuffer::PACKET_LESS, WebSocketProtocol::parse(in, out));
    }

    vector<char> last = maskedFrame(0x0, true, "");
    in.addBuffer(last);
    EXPECT_EQ(TC_NetWorkBuffer::PACKET_ERR, WebSocketProtocol::parse(in, out));
}
