/*
 * pointer_basics.c
 * Demonstrates pointer usage in C
 * CampusPe Cybersecurity Assignment - Task 4.1
 */

#include <stdio.h>

int main() {
    /* Create an integer variable representing a port number */
    int port = 80;

    /* Create a pointer that stores the memory address of 'port' */
    int *ptr = &port;

    printf("--- Pointer Basics Demo ---\n\n");

    /* Print port value using the variable directly */
    printf("Value via variable : port = %d\n", port);

    /* Print port value using the pointer (dereference with *) */
    printf("Value via pointer  : *ptr = %d\n", *ptr);

    /* Print the memory address stored in the pointer */
    printf("Memory address     : &port = %p\n", (void *)ptr);

    /* Change port to 443 using the pointer */
    *ptr = 443;

    printf("\nPort updated to 443 via pointer.\n");
    printf("New value via variable : port = %d\n", port);
    printf("New value via pointer  : *ptr = %d\n", *ptr);

    return 0;
}
