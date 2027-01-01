#include "Parser.hpp"
#include <arpa/nameser.h>
#include <cctype>
#include <cstring>
#include <resolv.h>
#include <utility>

// reads a 16 bit number and moves pos past it
static bool read16(const uint8_t*& pos, const uint8_t* end, uint16_t& out)
{
    if (end - pos < 2)
    {
        return false;
    }
    std::memcpy(&out, pos, 2);
    out = ntohs(out);
    pos += 2;
    return true;
}

// reads a name and moves pos past it, dn_expand follows the compression pointers
static bool readName(const uint8_t* start, const uint8_t*& pos, const uint8_t* end, std::string& out)
{
    char name[NS_MAXDNAME];
    int used = dn_expand(start, end, pos, name, sizeof(name));
    if (used < 0)
    {
        return false;
    }
    pos += used;

    out = name;
    for (char& c : out)
    {
        c = std::tolower(static_cast<unsigned char>(c));
    }
    return true;
}

bool Parser::parse(const uint8_t* data, size_t len, Source source, Packet& out)
{
    out = Packet();
    out.source = source;

    if(source == Source::Mirror)
    {
        return parseEthernet(out, data, len);
    }
    else
    {
        return parseIpv4(out, data, len);
    }
}


bool Parser::parseEthernet(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(ether_header))
    {
        return false;
    }
    p.eth = reinterpret_cast<const ether_header*>(data);    
    uint16_t type = ntohs(p.eth->ether_type);
    data += sizeof(ether_header);
    len  -= sizeof(ether_header);

    switch (type)
    {
    case ETHERTYPE_ARP:
        return parseArp(p, data, len);
    case ETHERTYPE_IP:
        return parseIpv4(p, data, len);
    default:
        return true;
    }
}

bool Parser::parseArp(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(ether_arp))
    {
        return false;
    }
    const ether_arp* arp = reinterpret_cast<const ether_arp*>(data);  
    if (ntohs(arp->arp_hrd) != ARPHRD_ETHER || ntohs(arp->arp_pro) != ETHERTYPE_IP || arp->arp_hln != 6 || arp->arp_pln != 4)
    {
        return false;
    }

    p.arp = arp;
    return true;
}

bool Parser::parseIpv4(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(ip))
    {
        return false;
    }

    const ip* iph = reinterpret_cast<const ip*>(data);
    if (iph->ip_v != 4)
    {
        return false;
    }

    size_t hdrLen = iph->ip_hl * 4;
    size_t totalLen = ntohs(iph->ip_len);

    // Header length: at least 20, and not past the buffer
    if (hdrLen < sizeof(ip) || hdrLen > len)
    {
        return false;
    }

    // Total length: covers the header, and not past the buffer
    if (totalLen < hdrLen || totalLen > len)
    {
        return false;
    }

    len = totalLen;
    p.ip4 = iph;
    if (ntohs(iph->ip_off) & IP_OFFMASK)
    {
        return true;
    }
    data += hdrLen;
    len -= hdrLen;
    switch(iph->ip_p)
    {
        case IPPROTO_TCP:  
            return parseTcp(p, data, len);
        case IPPROTO_UDP:  
            return parseUdp(p, data, len);
        case IPPROTO_ICMP: 
            return parseIcmp(p, data, len);
        default: 
            return true;
    }
}

bool Parser::parseTcp(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(tcphdr))
    {
        return false;
    }
    const tcphdr* tcph = reinterpret_cast<const tcphdr*>(data);
    size_t hdrLen = tcph->doff * 4;
    if(hdrLen < sizeof(tcphdr) || hdrLen > len)
    {
        return false;
    }
    p.tcp = tcph;
    data += hdrLen;
    len -= hdrLen;
    p.payload = data;
    p.payloadLen = len;
    return true;
}

bool Parser::parseUdp(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(udphdr))
    {
        return false;
    }
    const udphdr* udph = reinterpret_cast<const udphdr*>(data);
    size_t udpLen = ntohs(udph->len);
    if (udpLen < sizeof(udphdr) || udpLen > len) //the headers length is consatnt
    {
        return false;
    }
    p.udp = udph;
    len = udpLen;
    data += sizeof(udphdr);
    len -= sizeof(udphdr);
    p.payload = data;
    p.payloadLen = len;
    if (ntohs(udph->dest) == 67)   // DHCP server port
    {
        parseDhcp(p, data, len);
    }
    if (ntohs(udph->source) == 53 || ntohs(udph->dest) == 53)   // DNS port
    {
        parseDns(p, data, len);
    }
    return true;
}

bool Parser::parseIcmp(Packet& p, const uint8_t* data, size_t len)
{
    if(len < sizeof(icmphdr))
    {
        return false;
    }
    const icmphdr* icmp_hdr = reinterpret_cast<const icmphdr*>(data);
    p.icmp = icmp_hdr;
    data += sizeof(icmphdr);
    len -= sizeof(icmphdr);
    p.payload = data;
    p.payloadLen = len;
    return true;
}

bool Parser::parseDhcp(Packet& p, const uint8_t* data, size_t len)
{
    if (len < sizeof(dhcp))
    {
        return false;
    }
    const dhcp* dhcph = reinterpret_cast<const dhcp*>(data);
    if (dhcph->magic_cookie != htonl(0x63825363) || dhcph->htype != ARPHRD_ETHER || dhcph->hlen != ETH_ALEN)
    {
        return false;
    }

    p.dhcp = dhcph;
    p.payload = data + sizeof(dhcp);   // options start right after the cookie
    p.payloadLen = len - sizeof(dhcp);

    // walk the options looking for 53 (DISCOVER)
    const uint8_t* opts = p.payload;
    size_t pLen = p.payloadLen;
    size_t i = 0;

    while (i < pLen)
    {
        uint8_t type = opts[i];

        if (type == 0)                  // padding, 1 byte
        {
            i++;
            continue;
        }
        if (type == 255)                // end of options
        {
            break;
        }
        if (i + 1 >= pLen)               // no room for the length byte
        {
            break;
        }

        uint8_t optLen = opts[i + 1];
        if (i + 2 + optLen > pLen)       // value runs past the end
        {
            break;
        }

        if (type == 53 && optLen >= 1)  // message type
        {
            p.dhcpMsgType = opts[i + 2];
            break;
        }

        i += 2 + optLen;                // jump to the next entry
    }
    return true;
}

bool Parser::parseDns(Packet& p, const uint8_t* data, size_t len)
{
    HEADER header;
    if (len < sizeof(header))
    {
        return false;
    }
    std::memcpy(&header, data, sizeof(header));

    if (ntohs(header.qdcount) != 1)     // real dns messages carry one question
    {
        return false;
    }

    const uint8_t* pos = data + sizeof(header);
    const uint8_t* end = data + len;

    DnsMessage msg;
    msg.id = ntohs(header.id);
    msg.isResponse = header.qr;

    uint16_t qclass;
    if (!readName(data, pos, end, msg.name) || !read16(pos, end, msg.type) || !read16(pos, end, qclass))
    {
        return false;
    }

    uint16_t answers = ntohs(header.ancount);
    for (uint16_t i = 0; i < answers; i++)
    {
        std::string name;
        uint16_t type, rclass, ttlHigh, ttlLow, dataLen;
        if (!readName(data, pos, end, name) || !read16(pos, end, type) || !read16(pos, end, rclass) ||
            !read16(pos, end, ttlHigh) || !read16(pos, end, ttlLow) || !read16(pos, end, dataLen))
        {
            return false;
        }
        if (end - pos < dataLen)
        {
            return false;
        }

        if (type == ns_t_a && rclass == ns_c_in && dataLen == 4)
        {
            uint32_t address;
            std::memcpy(&address, pos, 4);
            msg.addresses.push_back(address);
        }
        pos += dataLen;                 // skips the types we don't need
    }

    p.dns = std::make_unique<DnsMessage>(std::move(msg));   // only a fully parsed message gets here
    return true;
}