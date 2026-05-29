#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

int main() {
    char buffer[100];
    
    // File Access: Read and Write
    int fd = open("testfile.txt", O_CREAT | O_RDWR, 0666);
    write(fd, "Test data\n", 10);
    lseek(fd, 0, SEEK_SET);
    read(fd, buffer, 10);
    close(fd);

    // Memory Mapping
    void *mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap failed");
        return 1;
    }

    // Network Interaction
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in server = {AF_INET, htons(8080), inet_addr("127.0.0.1")};
    sendto(sock, "Hello", 5, 0, (struct sockaddr *)&server, sizeof(server));
    close(sock);

    // Exit
    printf("Test program finished.\n");
    return 0;
}
