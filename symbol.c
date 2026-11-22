#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "disasm.h"

static Symbol *head = NULL;

/* Initialize symbol table */
void symbol_table_init(void) {
    head = NULL;
}

/* Insert a new symbol if the target address does not already exist */
void symbol_add(uint16_t address, const char *name) {
    if (symbol_find(address) != NULL) {
        return;
    }

    Symbol *node = (Symbol *)malloc(sizeof(Symbol));
    if (!node) {
        perror("Failed to allocate symbol node");
        exit(EXIT_FAILURE);
    }
    node->address = address;
    strncpy(node->name, name, sizeof(node->name) - 1);
    node->name[sizeof(node->name) - 1] = '\0';
    node->next = head;
    head = node;
}

/* Look up symbol name by address */
const char* symbol_find(uint16_t address) {
    Symbol *curr = head;
    while (curr) {
        if (curr->address == address) {
            return curr->name;
        }
        curr = curr->next;
    }
    return NULL;
}

/* Free all dynamically allocated nodes to guarantee zero memory leaks */
void symbol_table_free(void) {
    Symbol *curr = head;
    while (curr) {
        Symbol *temp = curr;
        curr = curr->next;
        free(temp);
    }
    head = NULL;
}