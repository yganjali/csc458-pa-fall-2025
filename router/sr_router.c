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

}

void sr_handle_arp_packet(struct sr_instance *sr, uint8_t *packet /* lent */,
                     unsigned int len, char *interface /* lent */) {
  printf("Handling arp packet\n");
  sr_arp_hdr_t *arp_hdr = (sr_arp_hdr_t *)(packet);
  
  /* Send packet to next_hop_ip */
  entry = sr_arpcache_lookup(sr->cache, arp_hdr->ar_tip);

  if (entry) {
    sr_send_packet(sr, packet, len, interface);
    free(entry);
  } else {
    req = sr_arpcache_queuereq(sr->cache, arp_hdr->ar_tip, packet, len, interface);
    handle_arpreq(req);
  }

  /* TODO: Double check where to put the check ARP reply or request */
  if (arp_hdr->ar_op == arp_op_request) {
    /* Handle ARP Request */
  } else if (arp_hdr->ar_op == arp_op_reply) {
    /* Handle ARP Reply */
  }
}