#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>

void packetHandler(u_char *args, const struct pcap_pkthdr * header, const u_char * packet)
{
    static int countOfPacket = 0;

    printf("\n=== %d ===\n", ++countOfPacket);
    printf("Length: %d bytes\n", header->len);
    printf("Cap length: %d bytes\n", header->caplen);
    printf("Timestamp: %ld.%ld\n", header->ts.tv_sec, header->ts.tv_usec);
}

void printInterfaceAddress(pcap_if_t *interface){

    pcap_addr_t * interfaceAddresses = interface->addresses;

    while (interfaceAddresses != NULL){

        if(interfaceAddresses->addr != NULL){
            if(interfaceAddresses->addr->sa_family == AF_INET){
                struct sockaddr_in *ipv4 = (struct sockaddr_in *)interfaceAddresses->addr;

                printf("IPv4 address: %s\n", inet_ntoa(ipv4->sin_addr));
                
            }
        }

        interfaceAddresses = interfaceAddresses->next;
    }

}

int main(int argc, char**argv)
{
    char errorBuffer[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    pcap_if_t *interfaceList;


    if(pcap_findalldevs(&interfaceList, errorBuffer) == PCAP_ERROR)
    {
        fprintf(stderr, "Could not list all interfaces: %s", errorBuffer);
        return 1;
    }


    pcap_if_t * interface;

    for(interface = interfaceList; interface != NULL; interface = interface->next)
    {
        printf("Name: %s (%s)\n", interface->name, interface->description);

        printInterfaceAddress(interface);
        
        handle = pcap_open_live(interface->name, 65536,1,1000,errorBuffer);

        if (handle == NULL)
        {
            fprintf(stderr, "Couldn't open device %s: %s\n", interface->name, errorBuffer);
            return 1;
        }

        pcap_loop(handle, 0, packetHandler, NULL);

        pcap_close(handle);
        
    }

    pcap_freealldevs(interfaceList);

    return 0;
    
}