/*
 * buffer_test.c
 * Demonstrates a classic stack buffer overflow vulnerability.
 * CampusPe Cybersecurity Assignment - Task 4.2
 *
 * COMPILE: gcc -fno-stack-protector -o buffer_test buffer_test.c
 * (Disable stack canary to see the raw overflow effect)
 *
 * WARNING: Educational purposes only. Never use strcpy() in production code.
 */

#include <stdio.h>
#include <string.h>

/*
 * Q1: WHAT HAPPENS WITH LONG INPUT?
 * When the user enters more than 15 characters (buffer size = 16, including
 * the null terminator), strcpy() keeps writing past the end of the buffer.
 * This overwrites adjacent stack memory — including the saved return address.
 * With stack protections disabled, the program will crash with a segmentation
 * fault (SIGSEGV) or behave unpredictably.
 *
 * Q2: WHY IS THIS DANGEROUS?
 * An attacker can craft an input that overwrites the return address with the
 * address of malicious shellcode (or an existing function like system()).
 * This allows arbitrary code execution — the attacker can gain a shell,
 * read files, install malware, etc., with the permissions of the running
 * process. Buffer overflows are one of the most historically exploited
 * vulnerability classes (e.g., Morris Worm, MS08-067).
 *
 * Q3: HOW TO FIX IT?
 * Option A (best): Use strncpy() and enforce the buffer limit:
 *     strncpy(buffer, input, sizeof(buffer) - 1);
 *     buffer[sizeof(buffer) - 1] = '\0';  // ensure null termination
 *
 * Option B: Use fgets() to read input safely:
 *     fgets(buffer, sizeof(buffer), stdin);
 *
 * Option C: Use snprintf() when building strings.
 *
 * Modern compilers also add mitigations:
 *   - Stack canaries   (-fstack-protector)
 *   - Address Space Layout Randomization (ASLR)
 *   - Non-executable stack (NX bit / DEP)
 */

void vulnerable_function(char *input) {
    char buffer[16];  /* Fixed-size buffer — only 16 bytes */

    printf("[*] Buffer address : %p\n", (void *)buffer);
    printf("[*] Input address  : %p\n", (void *)input);

    /* UNSAFE: strcpy does NOT check length — overflow occurs if input > 15 chars */
    strcpy(buffer, input);

    printf("[*] Copied string  : %s\n", buffer);
}

int main() {
    char input[256];

    printf("=== Buffer Overflow Demo ===\n");
    printf("Buffer size: 16 bytes\n\n");
    printf("Enter input (try 30+ characters to trigger overflow): ");

    /* fgets is used HERE just to safely read from stdin into the large input[]
     * array; the vulnerability is inside vulnerable_function() below. */
    if (fgets(input, sizeof(input), stdin) == NULL) {
        return 1;
    }

    /* Remove newline added by fgets */
    input[strcspn(input, "\n")] = '\0';

    printf("\n[*] You entered %zu characters.\n", strlen(input));
    vulnerable_function(input);

    printf("\n[*] Program finished normally.\n");
    return 0;
}
