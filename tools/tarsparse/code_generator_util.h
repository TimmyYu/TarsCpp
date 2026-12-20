/**
 * Tencent is pleased to support the open source community by making Tars available.
 *
 * Copyright (C) 2016THL A29 Limited, a Tencent company. All rights reserved.
 *
 * Licensed under the BSD 3-Clause License (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * https://opensource.org/licenses/BSD-3-Clause
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

#ifndef TARS_CODE_GENERATOR_UTIL_H
#define TARS_CODE_GENERATOR_UTIL_H

#include <cstddef>
#include <string>

namespace tars
{
namespace generator
{

enum class StringLiteralTarget
{
    Cxx,
    Java,
    JavaScript,
    CSharp,
    Python,
    ObjectiveC
};

namespace detail
{

inline char hexDigit(unsigned int value)
{
    static const char digits[] = "0123456789ABCDEF";
    return digits[value & 0x0f];
}

inline void appendOctalByte(std::string &output, unsigned char value)
{
    output += '\\';
    output += static_cast<char>('0' + ((value >> 6) & 0x03));
    output += static_cast<char>('0' + ((value >> 3) & 0x07));
    output += static_cast<char>('0' + (value & 0x07));
}

inline void appendHexByte(std::string &output, unsigned char value)
{
    output += "\\x";
    output += hexDigit(value >> 4);
    output += hexDigit(value);
}

inline void appendUnicode16(std::string &output, unsigned int value)
{
    output += "\\u";
    output += hexDigit(value >> 12);
    output += hexDigit(value >> 8);
    output += hexDigit(value >> 4);
    output += hexDigit(value);
}

inline void appendUnicode32(std::string &output, unsigned int value)
{
    output += "\\U";
    for (int shift = 28; shift >= 0; shift -= 4)
    {
        output += hexDigit(value >> shift);
    }
}

inline void appendUnicode(std::string &output, unsigned int value, StringLiteralTarget target)
{
    if (value <= 0xffff)
    {
        appendUnicode16(output, value);
        return;
    }

    if (target == StringLiteralTarget::Java || target == StringLiteralTarget::JavaScript)
    {
        value -= 0x10000;
        appendUnicode16(output, 0xd800 + (value >> 10));
        appendUnicode16(output, 0xdc00 + (value & 0x03ff));
        return;
    }

    appendUnicode32(output, value);
}

inline bool readUtf8(const std::string &value, std::size_t offset, unsigned int &codePoint, std::size_t &length)
{
    const unsigned char first = static_cast<unsigned char>(value[offset]);
    const std::size_t remaining = value.size() - offset;

    if (first >= 0xc2 && first <= 0xdf && remaining >= 2)
    {
        const unsigned char second = static_cast<unsigned char>(value[offset + 1]);
        if ((second & 0xc0) == 0x80)
        {
            codePoint = ((first & 0x1f) << 6) | (second & 0x3f);
            length = 2;
            return true;
        }
    }
    else if (first >= 0xe0 && first <= 0xef && remaining >= 3)
    {
        const unsigned char second = static_cast<unsigned char>(value[offset + 1]);
        const unsigned char third = static_cast<unsigned char>(value[offset + 2]);
        const bool validSecond = (second & 0xc0) == 0x80 &&
            !(first == 0xe0 && second < 0xa0) && !(first == 0xed && second >= 0xa0);
        if (validSecond && (third & 0xc0) == 0x80)
        {
            codePoint = ((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f);
            length = 3;
            return true;
        }
    }
    else if (first >= 0xf0 && first <= 0xf4 && remaining >= 4)
    {
        const unsigned char second = static_cast<unsigned char>(value[offset + 1]);
        const unsigned char third = static_cast<unsigned char>(value[offset + 2]);
        const unsigned char fourth = static_cast<unsigned char>(value[offset + 3]);
        const bool validSecond = (second & 0xc0) == 0x80 &&
            !(first == 0xf0 && second < 0x90) && !(first == 0xf4 && second >= 0x90);
        if (validSecond && (third & 0xc0) == 0x80 && (fourth & 0xc0) == 0x80)
        {
            codePoint = ((first & 0x07) << 18) | ((second & 0x3f) << 12) |
                ((third & 0x3f) << 6) | (fourth & 0x3f);
            length = 4;
            return true;
        }
    }

    return false;
}

inline void appendControl(std::string &output, unsigned char value, StringLiteralTarget target)
{
    switch (value)
    {
        case '\a':
            if (target == StringLiteralTarget::Cxx || target == StringLiteralTarget::CSharp ||
                target == StringLiteralTarget::Python || target == StringLiteralTarget::ObjectiveC)
            {
                output += "\\a";
            }
            else if (target == StringLiteralTarget::Java)
            {
                output += "\\007";
            }
            else
            {
                output += "\\x07";
            }
            return;
        case '\b': output += "\\b"; return;
        case '\t': output += "\\t"; return;
        case '\n': output += "\\n"; return;
        case '\v':
            if (target == StringLiteralTarget::Java)
            {
                output += "\\013";
            }
            else
            {
                output += "\\v";
            }
            return;
        case '\f': output += "\\f"; return;
        case '\r': output += "\\r"; return;
        default:
            break;
    }

    if (target == StringLiteralTarget::Cxx || target == StringLiteralTarget::Java ||
        target == StringLiteralTarget::ObjectiveC)
    {
        appendOctalByte(output, value);
    }
    else if (target == StringLiteralTarget::CSharp)
    {
        appendUnicode16(output, value);
    }
    else
    {
        appendHexByte(output, value);
    }
}

inline bool readLegacyEscape(const std::string &value, std::size_t offset, unsigned char &decoded)
{
    // The lexer retains named escapes as two bytes, but decodes escaped quotes and backslashes.
    if (value[offset] != '\\' || offset + 1 >= value.size())
    {
        return false;
    }

    switch (value[offset + 1])
    {
        case 'a': decoded = '\a'; return true;
        case 'b': decoded = '\b'; return true;
        case 'f': decoded = '\f'; return true;
        case 'n': decoded = '\n'; return true;
        case 'r': decoded = '\r'; return true;
        case 't': decoded = '\t'; return true;
        case 'v': decoded = '\v'; return true;
        case '?': decoded = '?'; return true;
        default: return false;
    }
}

} // namespace detail

inline std::string escapeStringLiteral(const std::string &value, StringLiteralTarget target)
{
    std::string output;
    output.reserve(value.size() * 2);

    for (std::size_t i = 0; i < value.size(); ++i)
    {
        unsigned char current = static_cast<unsigned char>(value[i]);
        unsigned char decoded = 0;
        if (detail::readLegacyEscape(value, i, decoded))
        {
            current = decoded;
            ++i;
        }

        if (current == '\\')
        {
            output += "\\\\";
        }
        else if (current == '"')
        {
            output += "\\\"";
        }
        else if (current == '?' && (target == StringLiteralTarget::Cxx || target == StringLiteralTarget::ObjectiveC))
        {
            output += "\\?";
        }
        else if (current < 0x20 || current == 0x7f)
        {
            detail::appendControl(output, current, target);
        }
        else if (current < 0x80)
        {
            output += static_cast<char>(current);
        }
        else if (target == StringLiteralTarget::Cxx)
        {
            detail::appendOctalByte(output, current);
        }
        else
        {
            unsigned int codePoint = 0;
            std::size_t length = 0;
            if (detail::readUtf8(value, i, codePoint, length))
            {
                detail::appendUnicode(output, codePoint, target);
                i += length - 1;
            }
            else if (target == StringLiteralTarget::Java || target == StringLiteralTarget::CSharp ||
                target == StringLiteralTarget::ObjectiveC)
            {
                detail::appendUnicode16(output, current);
            }
            else
            {
                detail::appendHexByte(output, current);
            }
        }
    }

    return output;
}

} // namespace generator
} // namespace tars

#endif
