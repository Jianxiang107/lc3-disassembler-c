#ifndef DISASM_H
#define DISASM_H

#include <stdint.h>
#include <stdbool.h>

#define MEMORY_SIZE 65536

/* Symbol table node implemented as a singly linked list */
typedef struct Symbol {
    uint16_t address;
    char name[32];
    struct Symbol *next;
} Symbol;

/* Static analysis metrics structure */
typedef struct {
    int total_words;
    int instructions;
    int alu_ops;
    int memory_ops;
    int control_ops;
    int trap_ops;
    int string_words;
    int subroutine_count;
} AnalysisStats;

/* Symbol table management functions */
void symbol_table_init(void);
void symbol_add(uint16_t address, const char *name);
const char* symbol_find(uint16_t address);
void symbol_table_free(void);

/* Helper utility functions */
int16_t sign_extend(uint16_t val, int bits);
uint16_t swap16(uint16_t val);
bool load_obj_file(const char *filename, uint16_t *memory, uint16_t *orig_addr, uint16_t *max_addr);

/* Disassembly and analysis pipeline */
void pass1_scan_symbols(uint16_t *memory, uint16_t orig_addr, uint16_t max_addr, AnalysisStats *stats);
int detect_stringz(const uint16_t *memory, uint16_t pc, uint16_t max_addr);
void disassemble_instruction(uint16_t *memory, uint16_t pc, AnalysisStats *stats);
void print_analysis_report(const AnalysisStats *stats, uint16_t orig_addr, uint16_t max_addr);

#endif