#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <openssl/evp.h>

#define LOG_FILE "report.txt"

int mmap_detected = 0;  // Global flag to track mmap

// Get current timestamp in "[DD-MMM-YY HH:MM:SS]" format
void get_timestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    strftime(buffer, size, "%d-%b-%y %H:%M:%S", tm_info);
}

// Compute MD5 and SHA256 hashes of the given file
void compute_hashes(const char *filename, char *md5_str, char *sha256_str) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        perror("Error opening file");
        return;
    }

    EVP_MD_CTX *md5_ctx = EVP_MD_CTX_new();
    EVP_MD_CTX *sha256_ctx = EVP_MD_CTX_new();
    unsigned char md5_hash[EVP_MAX_MD_SIZE], sha256_hash[EVP_MAX_MD_SIZE];
    unsigned int md5_len = 0, sha256_len = 0;
    unsigned char buffer[4096];

    EVP_DigestInit_ex(md5_ctx, EVP_md5(), NULL);
    EVP_DigestInit_ex(sha256_ctx, EVP_sha256(), NULL);

    size_t bytes;
    while ((bytes = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        EVP_DigestUpdate(md5_ctx, buffer, bytes);
        EVP_DigestUpdate(sha256_ctx, buffer, bytes);
    }

    EVP_DigestFinal_ex(md5_ctx, md5_hash, &md5_len);
    EVP_DigestFinal_ex(sha256_ctx, sha256_hash, &sha256_len);
    
    EVP_MD_CTX_free(md5_ctx);
    EVP_MD_CTX_free(sha256_ctx);
    fclose(file);

    for (unsigned int i = 0; i < md5_len; i++)
        sprintf(md5_str + (i * 2), "%02x", md5_hash[i]);

    for (unsigned int i = 0; i < sha256_len; i++)
        sprintf(sha256_str + (i * 2), "%02x", sha256_hash[i]);
}

void extract_strings(const char *filename) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        perror("Error opening file");
        return;
    }

    char buffer[256];
    int index = 0;
    
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        if ((ch >= 32 && ch <= 126)) {  // Printable ASCII range
            buffer[index++] = ch;
            if (index >= 255) {
                buffer[index] = '\0';
                printf("%s\n", buffer);
                index = 0;
            }
        } else {
            if (index > 4) {  // Print only strings of 4+ chars
                buffer[index] = '\0';
                printf("%s\n", buffer);
            }
            index = 0;
        }
    }
    fclose(file);
}



void trace_process(pid_t child) {
    int status;
    struct user_regs_struct regs;
    char timestamp[64];
    FILE *log_file = fopen(LOG_FILE, "w");

    waitpid(child, &status, 0);
    ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD);

    while (1) {
        ptrace(PTRACE_SYSCALL, child, 0, 0);
        waitpid(child, &status, 0);
        if (WIFEXITED(status)) {
            get_timestamp(timestamp, sizeof(timestamp));
            fprintf(log_file, "[INFO] [%s] Subprocess exited\n", timestamp);
            break;
        }

        ptrace(PTRACE_GETREGS, child, 0, &regs);
        get_timestamp(timestamp, sizeof(timestamp));

        // Log syscall number
        if (regs.orig_rax == SYS_mmap && mmap_detected == 0) {
            mmap_detected = 1;  // Set flag so we don't log again
            printf("[INFO] [%s] Subprocess called `mmap` for the first time\n", timestamp);
            fprintf(log_file, "[INFO] [%s] Subprocess called `mmap` for the first time\n", timestamp);
        }

        // File access
        if (regs.orig_rax == SYS_openat || regs.orig_rax == SYS_open) {
            printf("[INFO] [%s] Subprocess made file access (open)\n", timestamp);
            fprintf(log_file, "[INFO] [%s] Subprocess made file access (open)\n", timestamp);
        }
        if (regs.orig_rax == SYS_read) {
            printf("[INFO] [%s] Subprocess made file access (read)\n", timestamp);
            fprintf(log_file, "[INFO] [%s] Subprocess made file access (read)\n", timestamp);
        }
        if (regs.orig_rax == SYS_write) {
            printf("[INFO] [%s] Subprocess made file access (write)\n", timestamp);
            fprintf(log_file, "[INFO] [%s] Subprocess made file access (write)\n", timestamp);
        }

        // Detect networking
        if (regs.orig_rax == SYS_sendto) {
            printf("[INFO] [%s] Subprocess interacted with network\n", timestamp);
            fprintf(log_file, "[INFO] [%s] Subprocess interacted with network\n", timestamp);
        }
    }
    fclose(log_file);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <program_to_monitor>\n", argv[0]);
        return 1;
    }

    pid_t pid = fork();

    if (pid == 0) {
        // Child process: Execute the target program
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execl(argv[1], argv[1], NULL);
    } else {
        // Parent process: Monitor the child
        trace_process(pid);
    }

    return 0;
}

