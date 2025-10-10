#include "sr_router.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sr_arpcache.h"
#include "sr_if.h"
#include "sr_protocol.h"
#include "sr_rt.h"
#include "sr_utils.h"

/*---------------------------------------------------------------------
 * Method: sr_init(void)
 * Scope:  Global
 *
 * Initialize the routing subsystem
 *
 *---------------------------------------------------------------------*/

void sr_init(struct sr_instance *sr) {
  /* REQUIRES */
  assert(sr);

  /* Initialize cache and cache cleanup thread */
  sr_arpcache_init(&(sr->cache));

  pthread_attr_init(&(sr->attr));
  pthread_attr_setdetachstate(&(sr->attr), PTHREAD_CREATE_JOINABLE);
  pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
  pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
  pthread_t thread;

  pthread_create(&thread, &(sr->attr), sr_arpcache_timeout, sr);

  /* Add initialization code here! */

} /* -- sr_init -- */

/*---------------------------------------------------------------------
 * Method: sr_handlepacket(uint8_t* p,char* interface)
 * Scope:  Global
 *
 * This method is called each time the router receives a packet on the
 * interface.  The packet buffer, the packet length and the receiving
 * interface are passed in as parameters. The packet is complete with
 * ethernet headers.
 *
 * Note: Both the packet buffer and the character's memory are handled
 * by sr_vns_comm.c that means do NOT delete either.  Make a copy of the
 * packet instead if you intend to keep it around beyond the scope of
 * the method call.
 *
 *---------------------------------------------------------------------*/

void sr_handlepacket(struct sr_instance *sr, uint8_t *packet /* lent */,
                     unsigned int len, char *interface /* lent */) {
  /* REQUIRES */
  assert(sr);
  assert(packet);
  assert(interface);

  printf("*** -> Received packet of length %d \n", len);

  /* fill in code here */

  /* Get the ether type of packet */
  if (len < sizeof(sr_ethernet_hdr_t)) {
    fprintf(stderr, "Error in packet handling, it is smaller than ethernet header");
    return;
  }
  const uint16_t packet_ethtype = ethertype(packet);

  /* Make a copy of the packet */
  uint8_t *packet_cpy = malloc(len);
  if (packet_cpy == NULL) {
    fprintf(stderr, "Error in allocating memory for packet copy");
    return;
  }
  memcpy(packet_cpy, packet, len);

  /* Get the packet without ethernet header */
  uint8_t stripped_pkt = packet_cpy + sizeof(sr_ethernet_hdr_t);
  unsigned int stripped_len = len - sizeof(sr_ethernet_hdr_t);
  
  /* Handle packet based on ether type */
  if (packet_ethtype == ethertype_ip) {
    sr_handle_ip_packet(sr, packet_cpy, len, stripped_pkt, stripped_len, interface);
  } else if (packet_ethtype == ethertype_arp) {
    sr_handle_arp_packet(sr, packet_cpy, len, stripped_pkt, stripped_len, interface);
  } else {
    fprintf(stderr, "Error in identifying ether type");
    free(packet_cpy);
    return;
  }

  free(packet_cpy);
} /* end sr_ForwardPacket */

void sr_handle_ip_packet(struct sr_instance *sr, uint8_t *packet, unsigned int len,
                        uint8_t *ip_packet, unsigned int ip_len, char *interface) {
  printf("Handling ip packet\n");
  struct sr_ip_hdr_t *ip_hdr = (sr_ip_hdr_t *)(ip_packet);

  /* Check if packet needs to be forwarded */
  /* Loop through interface list */
  struct sr_if *curr_iface = sr->if_list;
  while (curr_iface) {
    if (ip_hdr->ip_dst == curr_iface->ip) { /* IP packet destined to me */
      /* ICMP Echo Request */

      /* TCP/UDP */
      
    } else {
      sr_forward_packet(sr, packet, len, ip_hdr, ip_len, interface);
    }
  }
}

void sr_forward_packet(struct sr_instance *sr, uint8_t *packet, unsigned int len,
                      struct sr_ip_hdr_t *ip_hdr, unsigned int ip_len, char *interface) {
  struct sr_ethernet_hdr_t *packet_ehdr = (sr_ethernet_hdr_t *)(packet);
  /* Sanity check packet */
  if (!sr_is_sane_check(ip_len, sr_ip_hdr_t *ip_hdr)) {
    return;
  }

  /* Decrement TTL */
  ip_hdr->ip_ttl--;
  /* Recompute checksum */
  ip_hdr->ip_sum = 0;
  ip_hdr->ip_sum = cksum(ip_hdr, ip_hdr->ip_hl);

  /* Perform LPM */
  struct sr_rt *longest_prefix_match = sr_get_longest_prefix_match(sr, ip_hdr);
  /* Packet not matched */
  if (longest_prefix_match == null) {
    fprintf(stderr, "Error in forwarding packet, LPM could not be found");
  }
  
  /* Send packet to next_hop_ip */
  struct sr_arpentry *entry = sr_arpcache_lookup(&sr->cache, longest_prefix_match->gw.s_addr); /* Check if next hop's IP is in cache */

  if (entry) {
    /* The packet is from current router to the next hop */
    memcpy(packet_ehdr->ether_shost, sr_get_interface(sr, interface)->addr, ETHER_ADDR_LEN); /* Make source of packet current router's address */
    memcpy(packet_ehdr->ether_dhost, entry->mac, ETHER_ADDR_LEN); /* Make target of packet the MAC address of next hop */

    sr_send_packet(sr, packet, len, interface);
    free(entry);
  } else {
    struct sr_arpreq *req = sr_arpcache_queuereq(&sr->cache, longest_prefix_match->gw.s_addr, packet, len, interface); /* TODO: Free req and req destroy in handler */
    handle_arpreq(req);
  }
}

boolean sr_is_sane_check(unsigned int ip_len, struct sr_ip_hdr_t *ip_hdr) {
  /* Check minimum length */
  if (ip_len < sizeof(sr_ip_hdr_t)) {
    fprintf(stderr, "Error in IP header, insufficient length\n");
    return false;
  }

  /* Check correct checksum */
  uint16_t curr_sum = ip_hdr->ip_sum; /* Save current checksum */
  ip_hdr->ip_sum = 0; /* Zero out checksum for cksum() to calculate accordingly */
  if (curr_sum != cksum(ip_hdr, ip_hdr->ip_hl)) {
    printf("Incorrect checksum");
    return false;
  }

  return true;
}

struct sr_rt *sr_get_longest_prefix_match(struct sr_instance *sr, struct sr_ip_hdr_t *ip_hdr) {
  struct sr_rt *curr_route = sr->routing_table;
  int longest_prefix = 0;
  struct sr_rt *longest_prefix_match;
  while (curr_route) {
    /* Use mask to get packet's and current route's prefix to match */
    int pkt_addr_prefix = ip_hdr->ip_dst & curr_route->mask.s_addr;
    int route_addr_prefix = curr_route->dest.s_addr & curr_route->mask.s_addr;

    /* Check if packet matches with route and is longer than previous match */
    if (pkt_addr_prefix == route_addr_prefix && curr_route->mask.s_addr > longest_prefix) { 
      /* Update match with the new longer prefix */
      longest_prefix = curr_route->mask.s_addr;
      longest_prefix_match = curr_route;
    }

    curr_route = curr_route.next;
  }

  return longest_prefix_match;
}

void sr_handle_arp_packet(struct sr_instance *sr, uint8_t *packet, unsigned int len,
                      uint8_t *arp_packet, unsigned int arp_len) {
  struct sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(arp_packet);
  struct sr_ethernet_hdr_t *packet_ehdr = (sr_ethernet_hdr_t *)(packet);

  /* Sanity check packet */
  if (arp_len < sizeof(sr_arp_hdr_t)) {
    fprintf(stderr, "Error in ARP packet handling, it is smaller than ARP header");
    return;
  }

  /* Get ARP operation type */
  unsigned short op_type = ntohs(arp_hdr->ar_op);
  if (op_type == arp_op_request) { /* Handle ARP Request */
    sr_handle_arp_request(sr, arp_hdr, packet_ehdr, len);
  } else if (arp_hdr->ar_op == arp_op_reply) { /* Handle ARP Reply */
    sr_handle_arp_reply(sr, arp_hdr);
  } else {
    fprintf(stderr, "Error in ARP operation, it is not request or a reply");
  }

  return;
}

void sr_handle_arp_request(struct sr_instance *sr, struct sr_arp_hdr_t *arp_hdr, sr_ethernet_hdr_t *packet_ehdr, unsigned int len) {
  printf("Handling arp request\n");

  /* Loop through interface list */
  struct sr_if *curr_iface = sr->if_list;
  while (curr_iface) {
    /* Find matching IP between router and ARP request */
    if (curr_iface->ip == arp_hdr->ar_tip) {
      /* Send corresponding ARP reply */
      uint8_t *reply_pkt = malloc(len);

      /* Initialise ARP reply ethernet header */
      struct sr_ethernet_hdr_t *reply_ehdr = (sr_ethernet_hdr_t *)(reply_pkt);
      reply_ehdr->ether_type = htons(ethertype_arp); /* Specify ethertype as ARP */

      /* Copy request ARP header into reply ARP header */
      struct sr_arp_hdr_t *reply_arp_hdr = (sr_arp_hdr_t *)(reply_pkt + sizeof(sr_ethernet_hdr_t));
      memcpy(reply_arp_hdr, arp_hdr);
      reply_arp_hdr->ar_op = arp_op_reply; /* Switch ARP operation from request to reply */
      
      /* The reply is from the ARP request's target to the ARP request's source */
      /* Make source of ARP reply the MAC/IP address of matching router */
      memcpy(reply_ehdr->ether_shost, curr_iface->addr, ETHER_ADDR_LEN);
      memcpy(reply_arp_hdr->ar_sha, curr_iface->addr, ETHER_ADDR_LEN);
      reply_arp_hdr->ar_sip = arp_hdr->tip;
      /* Make target of ARP reply the source of ARP request */
      memcpy(reply_ehdr->ether_dhost, packet_ehdr->ether_shost, ETHER_ADDR_LEN); /* Make source of original packet the reply's destination */
      memcpy(reply_arp_hdr->ar_tha, arp_hdr->sha, ETHER_ADDR_LEN);
      reply_arp_hdr->tip = arp_hdr->sip;

      /* Send and free ARP reply */
      sr_send_packet(sr, reply_pkt, len, curr_iface->name);
      free(reply_pkt);
    } else {
      curr_iface = curr_iface->next;
    } 
  }
}

void sr_handle_arp_reply(struct sr_instance *sr, struct sr_arp_hdr_t *arp_hdr) {
  printf("Handling arp reply\n");

  /* Cache IP->MAC mapping with arpcache_insert */
  struct sr_arpreq *arpreq = sr_arpcache_insert(&sr->cache, arp_hdr->ar_sha, arp_hdr->ar_sip); /* TODO: What's the difference with curr_iface->addr, arp_hdr->ar_tip? */
  /* if insert gives back pointer, send packets, else drop */
  if (arpreq == NULL) {
    return;
  }

  /* Loop through request's packets */
  struct sr_packet *curr_packet = arpreq->packets;
  while (curr_packet) {
    struct sr_packet *next_packet = curr_packet->next; /* get the next packet before handling sending current packet */

    /* Get interface's address as the MAC address */
    struct sr_if *curr_iface = sr_get_interface(sr, curr_packet->iface);
    if (curr_iface) {
      /* Update current packet's ethernet header */
      struct sr_ethernet_hdr_t *curr_packet_ehdr = (sr_ethernet_hdr_t *)(curr_packet->buf);
      /* The packet is from the ARP reply's target to the ARP reply's source */
      memcpy(curr_packet_ehdr->ether_shost, curr_iface->addr, ETHER_ADDR_LEN); /* Make source of packet the MAC address of router */
      memcpy(curr_packet_ehdr->ether_dhost, arp_hdr->ar_sha, ETHER_ADDR_LEN); /* Make target of packet the source of ARP reply */
      
      sr_send_packet(sr, curr_packet->buf, curr_packet->len, curr_packet->iface);
    } else {
      fprintf(stderr, "Error in sending queued packet, interface was not found");
    }
    
    curr_packet = next_packet;
  }
  sr_arpreq_destroy(&sr->cache, arpreq); /* Destroy arpreq after packets are sent */
}