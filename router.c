#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Pack_for_enqueue {
  char * packet;
  int interface;
  size_t length;
  uint32_t next_hop_enq;
}
Pack_for_enqueue;

//TRIE
#define N 2 //bit 0 sau 1

typedef struct TrieNode {
  struct TrieNode * children[N];
  struct route_table_entry * route;
}
TrieNode;

TrieNode * make_trienode() {
  TrieNode * node = (TrieNode * ) calloc(1, sizeof(TrieNode));
  node -> route = NULL;

  for (int i = 0; i < N; i++)
    node -> children[i] = NULL;

  return node;
}

TrieNode * insert_trie(TrieNode * root, struct route_table_entry * route) {
  TrieNode * temp = root;

  uint32_t prefix = ntohl(route -> prefix);
  uint32_t mask = ntohl(route -> mask);
  uint32_t prefix_clean = prefix & mask;

  int i = 31;
  int p_clean_len = 0;

  while (i >= 0) {
    if ((mask & (1 << i))) { //verific daca bitul de pe pozitia i din mask este 1;
      p_clean_len++;
      i--;
    } else break;
  }

  int bit_up = 31;
  int bit_low = 0;

  while (bit_low < p_clean_len) {
    int aux;
    if ((prefix_clean & (1 << bit_up)))
      aux = 1;
    else aux = 0;

    if (temp -> children[aux] == NULL)
      temp -> children[aux] = make_trienode();

    temp = temp -> children[aux];

    bit_low++;
    bit_up--;
  }

  temp -> route = route;
  return root;
}

struct route_table_entry * search_trie(TrieNode * root, uint32_t ip) {
  TrieNode * temp = root;
  struct route_table_entry * best_route = NULL;

  ip = ntohl(ip);

  int bit_up = 31;

  while (bit_up >= 0) {
    if (temp -> route != NULL)
      best_route = temp -> route;

    int bit;

    if ((ip & (1 << bit_up)) != 0)
      bit = 1;
    else bit = 0;

    if (temp -> children[bit] == NULL)
      break;

    temp = temp -> children[bit];
    bit_up--;
  }

  return best_route;
}

struct arp_table_entry * find_mac(struct arp_table_entry * arp_cache, uint32_t ip_known, int len) {
  int i;

  for (i = 0; i < len; i++) {
    if (arp_cache[i].ip == ntohl(ip_known))
      return & arp_cache[i];
  }

  return NULL;
}

void add_link_in_cache(struct arp_table_entry * arp_cache, uint32_t ip, uint8_t * mac, int * len) {
  int i;
  for (i = 0; i < ( * len); i++) {
    if (arp_cache[i].ip == ip) {
      memcpy(arp_cache[i].mac, mac, 6);
      return;
    }
  }

  arp_cache[ * len].ip = ip;
  memcpy(arp_cache[ * len].mac, mac, 6);
  ( * len) ++; //asa ramane global
}

//pack = ether_hdr__ip_hdr__icmp_hdr__64(payload) 
struct icmp_hdr * create_imcp_time_excedeed(char * initial, uint32_t initial_ip, uint8_t * initial_mac) {
  struct icmp_hdr * pack = malloc(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + /* payloadul */ sizeof(struct ip_hdr) + 8);
  memset(pack, 0, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);

  struct ether_hdr * ether_part = (struct ether_hdr * ) pack;
  struct ip_hdr * ip_part = (struct ip_hdr * )((char * ) pack + sizeof(struct ether_hdr));
  struct icmp_hdr * icmp_part = (struct icmp_hdr * )((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

  struct ether_hdr * init_eth = (struct ether_hdr * ) initial;
  struct ip_hdr * init_ip = (struct ip_hdr * )(initial + sizeof(struct ether_hdr));

  //incep cu ether
  memcpy(ether_part -> ethr_dhost, init_eth -> ethr_shost, 6);
  memcpy(ether_part -> ethr_shost, initial_mac, 6);
  ether_part -> ethr_type = htons(0x0800);

  ip_part -> ver = 4;
  ip_part -> ihl = 5;
  ip_part -> tos = 0;
  ip_part -> frag = htons(0);
  ip_part -> id = htons(4);
  ip_part -> ttl = 64;
  ip_part -> proto = 1;
  ip_part -> checksum = htons(0);
  ip_part -> tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
  ip_part -> source_addr = htonl(initial_ip);
  ip_part -> dest_addr = htonl(init_ip -> source_addr);

  icmp_part -> mtype = 11;
  icmp_part -> mcode = 0;
  icmp_part -> check = htons(0);

  init_ip -> ver = 4;
  memcpy((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr), init_ip, sizeof(struct ip_hdr) + 8);

  icmp_part -> check = checksum((uint16_t * ) icmp_part, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);

  return pack;
}

struct icmp_hdr * create_imcp_dest_unreachable(char * initial, uint32_t initial_ip, uint8_t * initial_mac) {
  struct icmp_hdr * pack = malloc(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + /* payloadul */ sizeof(struct ip_hdr) + 8);
  memset(pack, 0, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);

  struct ether_hdr * ether_part = (struct ether_hdr * ) pack;
  struct ip_hdr * ip_part = (struct ip_hdr * )((char * ) pack + sizeof(struct ether_hdr));
  struct icmp_hdr * icmp_part = (struct icmp_hdr * )((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

  struct ether_hdr * init_eth = (struct ether_hdr * ) initial;
  struct ip_hdr * init_ip = (struct ip_hdr * )(initial + sizeof(struct ether_hdr));

  //incep cu ether
  memcpy(ether_part -> ethr_dhost, init_eth -> ethr_shost, 6);
  memcpy(ether_part -> ethr_shost, initial_mac, 6);
  ether_part -> ethr_type = ntohs(0x0800);

  ip_part -> ver = 4;
  ip_part -> ihl = 5;
  ip_part -> tos = 0;
  ip_part -> frag = htons(0);
  ip_part -> id = htons(4);
  ip_part -> ttl = 64;
  ip_part -> proto = 1;
  ip_part -> checksum = htons(0);
  ip_part -> tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
  ip_part -> source_addr = htonl(initial_ip);
  ip_part -> dest_addr = htonl(init_ip -> source_addr);

  icmp_part -> mtype = 3;
  icmp_part -> mcode = 0;
  icmp_part -> check = htons(0);

  init_ip -> ver = 4;
  memcpy((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr), init_ip, sizeof(struct ip_hdr) + 8);

  icmp_part -> check = checksum((uint16_t * ) icmp_part, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);

  return pack;
}

struct icmp_hdr * create_icmp_echo(char * initial, size_t payload, uint32_t adresa_ip, uint8_t * adresa_mac) {
  struct ether_hdr * eth_init = (struct ether_hdr * ) initial;
  struct ip_hdr * ip_init = (struct ip_hdr * )(initial + sizeof(struct ether_hdr));
  struct icmp_hdr * icmp_init = (struct icmp_hdr * )(initial + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

  struct icmp_hdr * pack = malloc(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + payload);
  memset(pack, 0, sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + payload);

  struct ether_hdr * eth_pack = (struct ether_hdr * ) pack;
  struct ip_hdr * ip_pack = (struct ip_hdr * )((char * ) pack + sizeof(struct ether_hdr));
  struct icmp_hdr * icmp_pack = (struct icmp_hdr * )((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

  memcpy(eth_pack -> ethr_dhost, eth_init -> ethr_shost, 6);
  memcpy(eth_pack -> ethr_shost, adresa_mac, 6);
  eth_pack -> ethr_type = htons(0x0800);

  ip_pack -> ver = 4;
  ip_pack -> ihl = 5;
  ip_pack -> tos = 0;
  ip_pack -> frag = htons(0);
  ip_pack -> id = htons(4);
  ip_pack -> ttl = 64;
  ip_pack -> proto = 1;
  ip_pack -> checksum = htons(0);
  ip_pack -> tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + payload);
  ip_pack -> source_addr = htonl(adresa_ip);
  ip_pack -> dest_addr = htonl(ip_init -> source_addr);
  ip_pack -> checksum = checksum((uint16_t * ) ip_pack, sizeof(struct ip_hdr));

  icmp_pack -> mtype = 0;
  icmp_pack -> mcode = 0;
  icmp_pack -> check = htons(0);
  icmp_pack -> un_t.echo_t.id = htons(icmp_init -> un_t.echo_t.id);
  icmp_pack -> un_t.echo_t.seq = htons(icmp_init -> un_t.echo_t.seq);

  memcpy(((char * ) pack + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr)), (initial + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr)), payload);

  icmp_pack -> check = checksum((uint16_t * ) icmp_pack, sizeof(struct icmp_hdr) + payload);

  return pack;
}

char * create_arp_request(uint32_t ip_target, uint32_t adresa_ip, uint8_t * adresa_mac) {

  char * pack = malloc(sizeof(struct ether_hdr) + sizeof(struct arp_hdr));

  struct ether_hdr * eth_pack = (struct ether_hdr * ) pack;
  struct arp_hdr * arp_pack = (struct arp_hdr * )((char * ) pack + sizeof(struct ether_hdr));

  uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  uint8_t unknown[6];
  hwaddr_aton("00:00:00:00:00:00", unknown);
  memcpy(eth_pack -> ethr_dhost, broadcast, 6);
  memcpy(eth_pack -> ethr_shost, adresa_mac, 6);
  eth_pack -> ethr_type = htons(0x0806);

  arp_pack -> hw_type = htons(1);
  arp_pack -> proto_type = htons(0x0800);
  arp_pack -> hw_len = 6;
  arp_pack -> proto_len = 4;
  arp_pack -> opcode = htons(1);
  memcpy(arp_pack -> shwa, adresa_mac, 6);
  arp_pack -> sprotoa = adresa_ip;
  memcpy(arp_pack -> thwa, unknown, 6);
  arp_pack -> tprotoa = ip_target; //adresa ip next hop

  return pack;
}

char * create_arp_reply(uint32_t ip_target, uint8_t * mac_target, uint32_t adresa_ip, uint8_t * adresa_mac) {

  char * pack = malloc(sizeof(struct ether_hdr) + sizeof(struct arp_hdr));

  struct ether_hdr * eth_pack = (struct ether_hdr * ) pack;
  struct arp_hdr * arp_pack = (struct arp_hdr * )((char * ) pack + sizeof(struct ether_hdr));

  memcpy(eth_pack -> ethr_dhost, mac_target, 6);
  memcpy(eth_pack -> ethr_shost, adresa_mac, 6);
  eth_pack -> ethr_type = htons(0x0806);

  arp_pack -> hw_type = htons(1);
  arp_pack -> proto_type = htons(0x0800);
  arp_pack -> hw_len = 6;
  arp_pack -> proto_len = 4;
  arp_pack -> opcode = htons(2);
  memcpy(arp_pack -> shwa, adresa_mac, 6);
  arp_pack -> sprotoa = adresa_ip;
  memcpy(arp_pack -> thwa, mac_target, 6);
  arp_pack -> tprotoa = ip_target;

  return pack;
}

int main(int argc, char * argv[]) {

  char buf[MAX_PACKET_LEN]; //1500 de bytes

  // Do not modify this line
  init(argv + 2, argc - 2);

  //Parsare tabela de rutare
  struct route_table_entry route_table[100000];
  int rtable_size = read_rtable(argv[1], route_table);

  struct arp_table_entry cache[10];
  int cache_len = 0;

  //Coada pt arp_request
  queue q;
  q = create_queue();

  //Initializare trie
  TrieNode * trie_root = make_trienode();

  //Introduc in trie fiecare intrare din rtabletxt
  int i;
  for (i = 0; i < rtable_size; i++) {
    insert_trie(trie_root, & route_table[i]);
  }

  while (1) {

    size_t interface;
    size_t len;

    interface = recv_from_any_link(buf, & len);
    DIE(interface < 0, "recv_from_any_links");

    //printf("AM PRIMIT PACHET\n");

	//Extrag din pachet partea sa ether, asa cum mai jos o sa fac si cu partea ip, icmp sau arp (depinde de pachet)
    struct ether_hdr * ether = (struct ether_hdr * ) buf;

    if (ntohs(ether -> ethr_type) == 0x0800) {

      //printf("Am un pachet IP\n");

      struct ip_hdr * ip = (struct ip_hdr * )((char * ) buf + sizeof(struct ether_hdr));

	  //Partea de verificare ca checksum-ul nu s-a corupt
      uint16_t checksum_init = ntohs(ip -> checksum);
      ip -> checksum = 0;
      uint16_t aux = checksum((uint16_t * ) ip, sizeof(struct ip_hdr));
      if (aux != checksum_init) {
        //printf("checksum diferit ==> arunc pachetul\n");
        continue; //skip la o iteratie
      }

      if (ip -> ttl == 0 || ip -> ttl == 1) {

        //Mesaj icmp de tip time excedeed ===>> trebuie apelata functia de creere + trimitere pack icmp tip time excedeed

        //printf("pachetul are ttl <= 1 ==> icmp time excedeed\n");
        uint32_t initial_ip = inet_addr(get_interface_ip(interface));
        uint8_t adresa_mac[6];
        get_interface_mac(interface, adresa_mac); // trebuie castat ? 
        char * mesaj = (char * ) create_imcp_time_excedeed(buf, initial_ip, adresa_mac);

        send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8, mesaj, interface);

        continue;
      } else {

		//Scad eu ttl-ul deoarece s-a facut un forward, si recalculez checksum
        ip -> ttl--;
        ip -> checksum = 0;
        ip -> checksum = htons(checksum((uint16_t * ) ip, sizeof(struct ip_hdr)));

        //Verific daca e de tip Echo request (ping)
        if (ip -> dest_addr == inet_addr(get_interface_ip(interface))) {

          //printf("Routerul este destinatia ==> ICMP Echo\n");

          uint8_t adr_mac[6];
          get_interface_mac(interface, adr_mac);

          uint32_t adr_ip = inet_addr(get_interface_ip(interface));

          int payload_size = len - sizeof(struct ether_hdr) - sizeof(struct ip_hdr) - sizeof(struct icmp_hdr);

		  //Se apeleaza functia unde creez un pachet icmp_echo 
		  //router.c dispune de functii similare unde se creeaza pachete tip time_excedeed, destination_unreachable, arp_reply sau arp_request
          char * echo_reply = (char * ) create_icmp_echo(buf, payload_size, adr_ip, adr_mac);

          send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + payload_size, echo_reply, interface);

          continue;
        } else {
          //printf("Routerul nu este destinatia ==> Dirijarea pachetului\n");

		  //Caut ruta in trie

          struct route_table_entry * route = search_trie(trie_root, ip -> dest_addr);

          if (route == NULL) {

			//Daca nu se gaseste nicio ruta, atunci se primeste mesaj ICMP de tip Destination Unreachable

            //printf("ICMP tip DESTINATION UNREACHABLE\n");

            uint32_t ip_unr = inet_addr(get_interface_ip(interface));
            uint8_t mac_unr[6];
            get_interface_mac(interface, mac_unr);

            char * mesaj = (char * ) create_imcp_dest_unreachable(buf, ip_unr, mac_unr);

            send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8, mesaj, interface);

            continue;

          } else {

			//In acest caz s-a gasit ruta ==> Caut in cache sa vad daca exista MAC-ul

            struct arp_table_entry * search = find_mac(cache, route -> next_hop, cache_len);

            if (search == NULL) {

              Pack_for_enqueue * packy_enq = malloc(sizeof(Pack_for_enqueue));
              packy_enq -> packet = malloc(len);
              memcpy(packy_enq -> packet, buf, len);
              packy_enq -> interface = route -> interface;
              packy_enq -> next_hop_enq = route -> next_hop;
              packy_enq -> length = len;
              queue_enq(q, packy_enq);

              //printf("MAC nu este in cache ==> ARP Request\n");

              uint32_t ip_req = inet_addr(get_interface_ip(route -> interface));

              uint8_t mac_req[6];
              get_interface_mac(route -> interface, mac_req);

              char * arp_req = create_arp_request(route -> next_hop, ip_req, mac_req);

              send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), arp_req, route -> interface);
            } else {
              //Cazul in care legatura mac-ip exista in cache

              //printf("MAC este in cache ==> trimit pachetul");

              memcpy(ether -> ethr_dhost, search -> mac, 6);

              uint8_t mac_new[6];
              get_interface_mac(route -> interface, mac_new);

              memcpy(ether -> ethr_shost, mac_new, 6);

              send_to_link(len, buf, route -> interface);

              continue;
            }
          }
        }
      }

	  //Pachet de tip ARP
    } else if (ntohs(ether -> ethr_type) == 0x0806) {

      //1 = REQUEST, 2 = REPLY;
      //printf("Am un pachet ARP\n");

      struct arp_hdr * arp = (struct arp_hdr * )(buf + sizeof(struct ether_hdr));

      uint8_t adr_mac[6];
      get_interface_mac(interface, adr_mac);

      uint32_t adr_ip = inet_addr(get_interface_ip(interface));

      if (ntohs(arp -> opcode) == 1) {

        //Am nevoie de ip-ul meu, mac-ul meu si de ip-ul pe care il caut (tprotoa)
        //Dau reply

        //printf("Am primit ARP REQUEST\n");

        char * arp_reply = create_arp_reply(arp -> sprotoa, arp -> shwa, adr_ip, adr_mac);

        send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), arp_reply, interface);

        continue;
      } else if (ntohs(arp -> opcode) == 2) {

        //Introduc in cache legatura ip-mac
        //Trebuie sa scot din coada pachetul (sau pachetele) cu ip-ul care asteapta MAC
        //Actualizez cu mac-ul gasit

        //printf("Am primit ARP Reply\n");

        add_link_in_cache(cache, ntohl(arp -> sprotoa), arp -> shwa, & cache_len);

		//Elimin pe rand toate pachetele din coada. Pachetele "bune" sunt trimise mai departe prin API-ul de send
		//Pachetele care nu se potrivesc sunt puse intr-o noua coada. La final, pachetele care nu au fost bune se pun iar in coada initiala
        queue not_good_pack = create_queue();

        while (!queue_empty(q)) {
          Pack_for_enqueue * packy = (Pack_for_enqueue * ) queue_deq(q);

          if (packy -> next_hop_enq == arp -> sprotoa) {
            struct ether_hdr * packy_eth = (struct ether_hdr * ) packy -> packet;

            memcpy(packy_eth -> ethr_shost, packy_eth -> ethr_dhost, 6);
            memcpy(packy_eth -> ethr_dhost, arp -> shwa, 6);

            send_to_link(packy -> length, packy -> packet, packy -> interface);

          } else {
            queue_enq(not_good_pack, packy);
          }
        }

        //Pachetele care nu se potrivesc la acest arpreply se pun din nou in coada, poate se vor potrivi la urmatorul
        while (!queue_empty(not_good_pack)) {
          queue_enq(q, queue_deq(not_good_pack));
        }

      }

    }

    /* Note that packets received are in network order,
		any header field which has more than 1 byte will need to be converted to
		host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
		sending a packet on the link

  }
}