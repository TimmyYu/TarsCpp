#include "servant/WebSocketProtocol.h"
#include "gtest/gtest.h"

using namespace tars;

namespace
{

class TestWebSocketProtocol : public WebSocketProtocol
{
public:
    using WebSocketProtocol::parseBin;
    using WebSocketProtocol::parseDataHeader;
};

std::vector<char> extendedFrame(uint64_t payloadSize)
{
    std::vector<char> frame(14, 0);
    frame[0] = static_cast<char>(0x82);
    frame[1] = static_cast<char>(0xff);
    for (size_t i = 0; i < sizeof(payloadSize); ++i)
    {
        frame[9 - i] = static_cast<char>((payloadSize >> (i * 8)) & 0xff);
    }
    return frame;
}

}

TEST(WebSocketProtocolTest, RejectsWrappedPayloadLength)
{
    const uint64_t invalidSizes[] = {0xffffffffULL, 0x100000000ULL};
    for (size_t i = 0; i < sizeof(invalidSizes) / sizeof(invalidSizes[0]); ++i)
    {
        const std::vector<char> frame = extendedFrame(invalidSizes[i]);
        TC_NetWorkBuffer in(NULL);
        in.addBuffer(frame);

        size_t expectedSize = 0;
        uint64_t payloadSize = 0;
        size_t masksOffset = 0;
        size_t startLength = 0;
        bool multiFrame = false;

        EXPECT_EQ(WebSocketProtocol::eUndefinedFailure,
                  TestWebSocketProtocol::parseDataHeader(in, expectedSize, payloadSize,
                                                         masksOffset, startLength, multiFrame));
    }
}

TEST(WebSocketProtocolTest, RejectsBinaryBeforeHandshake)
{
    const std::vector<char> frame = extendedFrame(0x100000000ULL);
    TC_NetWorkBuffer in(NULL);
    in.addBuffer(frame);
    std::vector<char> out;

    EXPECT_EQ(TC_NetWorkBuffer::PACKET_ERR, WebSocketProtocol::parse(in, out));
    EXPECT_TRUE(out.empty());
}

TEST(WebSocketProtocolTest, AcceptsOrdinaryMaskedPayload)
{
    const char frame[] = {
        static_cast<char>(0x82), static_cast<char>(0x82),
        1, 2, 3, 4,
        static_cast<char>('h' ^ 1), static_cast<char>('i' ^ 2)
    };
    TC_NetWorkBuffer in(NULL);
    in.addBuffer(frame, sizeof(frame));
    std::vector<char> out;

    ASSERT_EQ(TC_NetWorkBuffer::PACKET_FULL, TestWebSocketProtocol::parseBin(in, out));
    ASSERT_EQ(2U, out.size());
    EXPECT_EQ('h', out[0]);
    EXPECT_EQ('i', out[1]);
}

TEST(WebSocketProtocolTest, PreservesSuccessfulHandshake)
{
    TC_HttpRequest request;
    request.setHeader("Sec-WebSocket-Version", "13");
    request.setHeader("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
    std::string response;

    ASSERT_EQ(WebSocketProtocol::eSuccess, WebSocketProtocol::processHandshake(request, response));
    EXPECT_NE(std::string::npos, response.find("HTTP/1.1 101 Switching Protocols"));
    EXPECT_NE(std::string::npos, response.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}
