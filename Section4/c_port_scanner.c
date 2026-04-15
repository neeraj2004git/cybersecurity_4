/*
 * c_port_scanner.c
 * Simple TCP port scanner using POSIX sockets.
 * CampusPe Cybersecurity Assignment - Task 4.3
 *
 * COMPILE: gcc -o c_port_scanner c_port_scanner.c
 * RUN    : ./c_port_scanner
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <errno.h>

#define TARGET_IP   "127.0.0.1"
#define TIMEOUT_SEC  1

/*
 * scan_port() - Attempts a TCP connect to ip:port.
 * Returns 1 if the port is OPEN, 0 if CLOSED/filtered.
 */
int scan_port(const char *ip, int port) {
    int sock;
    struct sockaddr_in target;
    struct timeval timeout;
    int result;

    /* Create a TCP socket */
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        return 0;
    }

    /* Set connection timeout */
    timeout.tv_sec  = TIMEOUT_SEC;
    timeout.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    /* Build target address structure */
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &target.sin_addr) <= 0) {
        fprintf(stderr, "Invalid IP address: %s\n", ip);
        close(sock);
        return 0;
    }

    /* Attempt connection */
    result = connect(sock, (struct sockaddr *)&target, sizeof(target));
    close(sock);

    /* connect() returns 0 on success (port open) */
    return (result == 0) ? 1 : 0;
}

int main() {
    int ports[] = {22, 80, 443, 3306};
    int num_ports = sizeof(ports) / sizeof(ports[0]);
    int i, open_count = 0;

    printf("=========================================\n");
    printf("  C Port Scanner\n");
    printf("  Target: %s\n", TARGET_IP);
    printf("=========================================\n\n");

    for (i = 0; i < num_ports; i++) {
        int is_open = scan_port(TARGET_IP, ports[i]);
        if (is_open) {
            printf("Port %d: OPEN\n", ports[i]);
            open_count++;
        } else {
            printf("Port %d: CLOSED\n", ports[i]);
        }
    }

    printf("\n-----------------------------------------\n");
    printf("Scan complete. %d/%d port(s) open.\n", open_count, num_ports);
    printf("=========================================\n");

    return 0;
}
