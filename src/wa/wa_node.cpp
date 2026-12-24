#include "wa_node.hpp"
#include <cstdio>

namespace wa {

const std::string* Node::attr(const std::string& k) const
{
    for (size_t i = 0; i < attrs.size(); ++i)
        if (attrs[i].first == k) return &attrs[i].second;
    return 0;
}

std::string Node::attrOr(const std::string& k, const std::string& def) const
{
    const std::string* v = attr(k);
    return v ? *v : def;
}

void Node::setAttr(const std::string& k, const std::string& v)
{
    for (size_t i = 0; i < attrs.size(); ++i) {
        if (attrs[i].first == k) { attrs[i].second = v; return; }
    }
    attrs.push_back(std::make_pair(k, v));
}

const Node* Node::child(const std::string& t) const
{
    if (kind != Children) return 0;
    for (size_t i = 0; i < kids.size(); ++i)
        if (kids[i].tag == t) return &kids[i];
    return 0;
}

std::string Node::asText() const
{
    if (kind == Text)   return text;
    if (kind == Binary) return std::string((const char*)(bin.empty() ? (const unsigned char*)"" : &bin[0]), bin.size());
    return std::string();
}

bool Node::looksUtf8() const
{
    const unsigned char* p;
    size_t n;
    if (kind == Text)        { p = (const unsigned char*)text.data(); n = text.size(); }
    else if (kind == Binary) { p = bin.empty() ? (const unsigned char*)"" : &bin[0]; n = bin.size(); }
    else return false;

    for (size_t i = 0; i < n; ) {
        unsigned char c = p[i];
        if (c == 0x00) return false;
        size_t extra;
        if      (c < 0x80) extra = 0;
        else if ((c & 0xE0) == 0xC0) extra = 1;
        else if ((c & 0xF0) == 0xE0) extra = 2;
        else if ((c & 0xF8) == 0xF0) extra = 3;
        else return false;
        if (i + extra >= n + (extra ? 0 : 1)) { if (i + extra >= n) return false; }
        for (size_t k = 1; k <= extra; ++k)
            if ((p[i + k] & 0xC0) != 0x80) return false;
        i += extra + 1;
    }
    return true;
}

static std::string hexPreview(const Bytes& b, size_t max = 16)
{
    static const char* H = "0123456789abcdef";
    std::string out;
    size_t n = b.size() < max ? b.size() : max;
    for (size_t i = 0; i < n; ++i) {
        out += H[(b[i] >> 4) & 0xF];
        out += H[b[i] & 0xF];
    }
    if (b.size() > n) out += "..";
    return out;
}

std::string Node::dump(int indent) const
{
    std::string pad(indent * 2, ' ');
    std::string out = pad + "<" + tag;
    for (size_t i = 0; i < attrs.size(); ++i)
        out += " " + attrs[i].first + "=\"" + attrs[i].second + "\"";

    if (kind == Empty) return out + "/>";

    out += ">";
    if (kind == Text) {
        out += text;
    } else if (kind == Binary) {
        char buf[64];
        std::sprintf(buf, "[%lu bytes: ", (unsigned long)bin.size());
        out += buf + hexPreview(bin) + "]";
    } else {
        out += "\n";
        for (size_t i = 0; i < kids.size(); ++i)
            out += kids[i].dump(indent + 1) + "\n";
        out += pad;
    }
    return out + "</" + tag + ">";
}

} /* namespace wa */
