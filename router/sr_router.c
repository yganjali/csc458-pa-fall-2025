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
  const uint16_t packet_ethtype = ethertype(packet);

  /* Make a copy of the packet */
  uint8_t *packet_cpy = malloc(len);
  if (packet_cpy == NULL) {
    fprintf(stderr, "Error in allocating memory for packet copy");
    return;
  }
  memcpy(packet_cpy, packet, len);
  print_hdrs(packet_cpy, len);
  
  /* Handle packet based on ether type */
  if (packet_ethtype == ethertype_ip) {
    sr_handle_ip_packet(sr, packet_cpy, len, interface);
  } else if (packet_ethtype == ethertype_arp) {
    sr_handle_arp_packet(sr, packet_cpy, len, interface);
  } else {
    fprintf(stderr, "Error in identifying ether type");
    free(packet_cpy);
    return;
  }

  free(packet_cpy);
} /* end sr_ForwardPacket */

void sr_handle_ip_packet(struct sr_instance *sr, uint8_t *packet /* lent */,
                     unsigned int len, char *interface /* lent */) {
  printf("Handling ip packet\n");

  /* Sanity check packet */
  /* Check minimum length */
  minlength += sizeof(sr_ip_hdr_t);
  if (length < minlength) {
    fprintf(stderr, "Error in IP header, insufficient length\n");
    return;
  }
  /* Check correct checksum */

  /* Check if packet needs to be forwarded */

  /* Forward packet */
  sr_forward_packet(sr, packet, len, interface);

}

void sr_handle_arp_packet(struct sr_instance *sr, uint8_t *packet /* lent */,
                     unsigned int len, char *interface /* lent */) {
  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(packet);
  
  if (arp_hdr->ar_op == arp_op_request) { /* Handle ARP Request */
    printf("Handling arp request\n");
    sr_if *curr_iface = sr->if_list;
    while (curr_iface != NULL) {
      if (curr_iface->ip == arp_hdr->ar_tip) {
        arp_hdr->ar_op = arp_op_reply;
        /* TODO: Brush up on C, do I need to cast arp_hdr back, or can I use packet
        and the ar_op change will still persist? */
        sr_send_packet(sr, (uint8_t *)arp_hdr, len, curr_iface->name); /* TODO: Should it be iface or curr_iface->name? */
        curr_iface = NULL; /* Exit out of loop */
      } else {
        curr_iface = curr_iface->next;
      }
    }
  } else if (arp_hdr->ar_op == arp_op_reply) { /* Handle ARP Reply */
    printf("Handling arp reply\n");
    /* Check if tip is a router ip (assume router ip is MAC address) TODO: Is this what is handled through the ARP request?*/

    /* Get interface's address as the MAC address */
    struct sr_if *curr_iface = sr_get_interface(sr, interface);
    /* Cache IP->MAC mapping with arpcache_insert */
    struct sr_arpreq *arpreq = sr_arpcache_insert(sr->cache, curr_iface->addr, arp_hdr->ar_tip);
    /* if insert gives back pointer, send packets, else drop */
    if (arpreq == NULL) {
      return;
    }
    struct sr_packet *curr_packet = arpreq->packets;
    while (sr_packet != NULL) {
      struct sr_packet *next_packet = curr_packet->next; /* get the next packet before handling sending current packet */
      sr_send_packet(sr, curr_packet, curr_packet->len, curr_packet->iface);
      curr_packet = next_packet;
    }
  } else {
    fprintf(stderr, "Error in ARP operation, it is not request or a reply");
    return;
  }
}

void sr_forward_packet(struct sr_instance *sr, uint8_t *packet /* lent */,
                    unsigned int len, char *interface /* lent */) {
  /* Send packet to next_hop_ip */
  entry = sr_arpcache_lookup(sr->cache, arp_hdr->ar_tip); /* Check if IP is in cache */

  if (entry) {
    sr_send_packet(sr, packet, len, interface);
    free(entry);
  } else {
    req = sr_arpcache_queuereq(sr->cache, arp_hdr->ar_tip, packet, len, interface); /* TODO: Free req and req destroy in handler */
    handle_arpreq(req);
  }
}