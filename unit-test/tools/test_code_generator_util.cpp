#include "gtest/gtest.h"
#include "tools/tarsparse/code_generator_util.h"

using tars::generator::StringLiteralTarget;
using tars::generator::escapeStringLiteral;

TEST(CodeGeneratorStringLiteral, PreservesOrdinaryDefaults)
{
    const std::string value = "ordinary default";

    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::Cxx));
    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::Java));
    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::JavaScript));
    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::CSharp));
    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::Python));
    EXPECT_EQ(value, escapeStringLiteral(value, StringLiteralTarget::ObjectiveC));
    EXPECT_TRUE(escapeStringLiteral("", StringLiteralTarget::Cxx).empty());
}

TEST(CodeGeneratorStringLiteral, EscapesDelimiterInjection)
{
    const std::string payload = R"(\"; injected(); //)";

    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::Cxx));
    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::Java));
    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::JavaScript));
    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::CSharp));
    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::Python));
    EXPECT_EQ(R"(\\\"; injected(); //)", escapeStringLiteral(payload, StringLiteralTarget::ObjectiveC));
}

TEST(CodeGeneratorStringLiteral, PreservesLegacyEscapes)
{
    const std::string value = R"(line\nnext\t?)";

    EXPECT_EQ(R"(line\nnext\t\?)", escapeStringLiteral(value, StringLiteralTarget::Cxx));
    EXPECT_EQ(R"(line\nnext\t?)", escapeStringLiteral(value, StringLiteralTarget::Java));
    EXPECT_EQ(R"(line\nnext\t?)", escapeStringLiteral(value, StringLiteralTarget::JavaScript));
    EXPECT_EQ(R"(line\nnext\t?)", escapeStringLiteral(value, StringLiteralTarget::CSharp));
}

TEST(CodeGeneratorStringLiteral, EncodesControlBytes)
{
    const char bytes[] = {'\0', '\1', '\a', '\b', '\t', '\n', '\v', '\f', '\r', '\177'};
    const std::string value(bytes, sizeof(bytes));

    EXPECT_EQ(R"(\000\001\a\b\t\n\v\f\r\177)", escapeStringLiteral(value, StringLiteralTarget::Cxx));
    EXPECT_EQ(R"(\000\001\007\b\t\n\013\f\r\177)", escapeStringLiteral(value, StringLiteralTarget::Java));
    EXPECT_EQ(R"(\x00\x01\x07\b\t\n\v\f\r\x7F)", escapeStringLiteral(value, StringLiteralTarget::JavaScript));
    EXPECT_EQ(R"(\u0000\u0001\a\b\t\n\v\f\r\u007F)", escapeStringLiteral(value, StringLiteralTarget::CSharp));
    EXPECT_EQ(R"(\x00\x01\a\b\t\n\v\f\r\x7F)", escapeStringLiteral(value, StringLiteralTarget::Python));
}

TEST(CodeGeneratorStringLiteral, EncodesUnicodeSeparators)
{
    const std::string value = "\xE2\x80\xA8\xF0\x9F\x98\x80";

    EXPECT_EQ(R"(\342\200\250\360\237\230\200)", escapeStringLiteral(value, StringLiteralTarget::Cxx));
    EXPECT_EQ(R"(\u2028\uD83D\uDE00)", escapeStringLiteral(value, StringLiteralTarget::Java));
    EXPECT_EQ(R"(\u2028\uD83D\uDE00)", escapeStringLiteral(value, StringLiteralTarget::JavaScript));
    EXPECT_EQ(R"(\u2028\U0001F600)", escapeStringLiteral(value, StringLiteralTarget::CSharp));
    EXPECT_EQ(R"(\u2028\U0001F600)", escapeStringLiteral(value, StringLiteralTarget::Python));
    EXPECT_EQ(R"(\u2028\U0001F600)", escapeStringLiteral(value, StringLiteralTarget::ObjectiveC));
}
