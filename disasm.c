#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "disasm.h"

/* Convert 16-bit word between Big-Endian and Little-Endian */
uint16_t swap16(uint16_t val) {
    return (val << 8) | (val >> 8);
}

/* Sign-extend a two's complement integer to 16 bits */
int16_t sign_extend(uint16_t val, int bits) {
    if ((val >> (bits - 1)) & 1) {
        val |= (0xFFFF << bits);
    }
    return (int16_t)val;
}

/* Load LC-3 object file (.obj) into internal memory buffer */
bool load_obj_file(const char *filename, uint16_t *memory, uint16_t *orig_addr, uint16_t *max_addr) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        perror("Error opening file");
        return false;
    }

    uint16_t orig;
    if (fread(&orig, sizeof(uint16_t), 1, file) != 1) {
        fclose(file);
        return false;
    }
    *orig_addr = swap16(orig);

    uint16_t curr = *orig_addr;
    uint16_t word;
    while (fread(&word, sizeof(uint16_t), 1, file) == 1) {
        memory[curr++] = swap16(word);
        if (curr == 0) break;
    }
    *max_addr = curr;

    fclose(file);
    return true;
}

/* Pass 1: Scan for control/memory instructions, populate symbols, count subroutines */
void pass1_scan_symbols(uint16_t *memory, uint16_t orig_addr, uint16_t max_addr, AnalysisStats *stats) {
    char label_buf[32];
    for (uint16_t pc = orig_addr; pc < max_addr; pc++) {
        uint16_t instr = memory[pc];
        uint16_t opcode = (instr >> 12) & 0xF;
        uint16_t target = 0;
        bool has_target = false;

        if (opcode == 0x0) { /* BR */
            int16_t offset9 = sign_extend(instr & 0x1FF, 9);
            target = pc + 1 + offset9;
            has_target = true;
        } else if (opcode == 0x4 && ((instr >> 11) & 0x1)) { /* JSR */
            int16_t offset11 = sign_extend(instr & 0x7FF, 11);
            target = pc + 1 + offset11;
            has_target = true;
            stats->subroutine_count++;
        } else if (opcode == 0x2 || opcode == 0x3 || opcode == 0xA || opcode == 0xB || opcode == 0xE) {
            /* LD, ST, LDI, STI, LEA */
            int16_t offset9 = sign_extend(instr & 0x1FF, 9);
            target = pc + 1 + offset9;
            has_target = true;
        }

        if (has_target && target >= orig_addr && target < max_addr) {
            snprintf(label_buf, sizeof(label_buf), "LINE_x%04X", target);
            symbol_add(target, label_buf);
        }
    }
}

/* Heuristic detection: identify null-terminated ASCII strings (length >= 3) */
int detect_stringz(const uint16_t *memory, uint16_t pc, uint16_t max_addr) {
    int len = 0;
    while ((pc + len) < max_addr) {
        uint16_t w = memory[pc + len];
        if (w == 0x0000) {
            return (len >= 3) ? len + 1 : 0;
        }
        if (!isprint((char)w)) return 0;
        len++;
    }
    return 0;
}

/* Pass 2: Disassemble a single instruction and update classification metrics */
void disassemble_instruction(uint16_t *memory, uint16_t pc, AnalysisStats *stats) {
    uint16_t instr = memory[pc];
    uint16_t opcode = (instr >> 12) & 0xF;
    uint16_t dr     = (instr >> 9) & 0x7;
    uint16_t sr1    = (instr >> 6) & 0x7;

    stats->instructions++;

    const char *lbl = symbol_find(pc);
    if (lbl) {
        printf("%-11s", lbl);
    } else {
        printf("           ");
    }

    printf("x%04X:  %04X    ", pc, instr);

    switch (opcode) {
        case 0x0: { /* BR */
            stats->control_ops++;
            uint16_t nzp = (instr >> 9) & 0x7;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *br_names[] = {"NOP", "BRp", "BRz", "BRzp", "BRn", "BRnp", "BRnz", "BR"};
            const char *t_lbl = symbol_find(target);
            if (t_lbl)
                printf("%-5s %s\n", br_names[nzp], t_lbl);
            else
                printf("%-5s #%d (x%04X)\n", br_names[nzp], off9, target);
            break;
        }
        case 0x1: /* ADD */
            stats->alu_ops++;
            if ((instr >> 5) & 0x1)
                printf("ADD   R%d, R%d, #%d\n", dr, sr1, sign_extend(instr & 0x1F, 5));
            else
                printf("ADD   R%d, R%d, R%d\n", dr, sr1, instr & 0x7);
            break;

        case 0x2: { /* LD */
            stats->memory_ops++;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *t_lbl = symbol_find(target);
            printf("LD    R%d, %s\n", dr, t_lbl ? t_lbl : "DATA");
            break;
        }
        case 0x3: { /* ST */
            stats->memory_ops++;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *t_lbl = symbol_find(target);
            printf("ST    R%d, %s\n", dr, t_lbl ? t_lbl : "DATA");
            break;
        }
        case 0x4: /* JSR / JSRR */
            stats->control_ops++;
            if ((instr >> 11) & 0x1) {
                int16_t off11 = sign_extend(instr & 0x7FF, 11);
                uint16_t target = pc + 1 + off11;
                const char *t_lbl = symbol_find(target);
                printf("JSR   %s\n", t_lbl ? t_lbl : "SUBROUTINE");
            } else {
                printf("JSRR  R%d\n", (instr >> 6) & 0x7);
            }
            break;

        case 0x5: /* AND */
            stats->alu_ops++;
            if ((instr >> 5) & 0x1)
                printf("AND   R%d, R%d, #%d\n", dr, sr1, sign_extend(instr & 0x1F, 5));
            else
                printf("AND   R%d, R%d, R%d\n", dr, sr1, instr & 0x7);
            break;

        case 0x6: /* LDR */
            stats->memory_ops++;
            printf("LDR   R%d, R%d, #%d\n", dr, sr1, sign_extend(instr & 0x3F, 6));
            break;

        case 0x7: /* STR */
            stats->memory_ops++;
            printf("STR   R%d, R%d, #%d\n", dr, sr1, sign_extend(instr & 0x3F, 6));
            break;

        case 0x8: /* RTI */
            stats->control_ops++;
            printf("RTI\n");
            break;

        case 0x9: /* NOT */
            stats->alu_ops++;
            printf("NOT   R%d, R%d\n", dr, sr1);
            break;

        case 0xA: { /* LDI */
            stats->memory_ops++;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *t_lbl = symbol_find(target);
            printf("LDI   R%d, %s\n", dr, t_lbl ? t_lbl : "DATA");
            break;
        }
        case 0xB: { /* STI */
            stats->memory_ops++;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *t_lbl = symbol_find(target);
            printf("STI   R%d, %s\n", dr, t_lbl ? t_lbl : "DATA");
            break;
        }
        case 0xC: /* JMP / RET */
            stats->control_ops++;
            if (sr1 == 7)
                printf("RET\n");
            else
                printf("JMP   R%d\n", sr1);
            break;

        case 0xE: { /* LEA */
            stats->memory_ops++;
            int16_t off9 = sign_extend(instr & 0x1FF, 9);
            uint16_t target = pc + 1 + off9;
            const char *t_lbl = symbol_find(target);
            printf("LEA   R%d, %s\n", dr, t_lbl ? t_lbl : "DATA");
            break;
        }
        case 0xF: { /* TRAP */
            stats->trap_ops++;
            uint8_t trapvec = instr & 0xFF;
            switch (trapvec) {
                case 0x20: printf("GETC\n"); break;
                case 0x21: printf("OUT\n"); break;
                case 0x22: printf("PUTS\n"); break;
                case 0x23: printf("IN\n"); break;
                case 0x24: printf("PUTSP\n"); break;
                case 0x25: printf("HALT\n"); break;
                default:   printf("TRAP  x%02X\n", trapvec); break;
            }
            break;
        }
        default:
            printf(".FILL x%04X\n", instr);
            break;
    }
}

/* Print structured static analysis metrics */
void print_analysis_report(const AnalysisStats *stats, uint16_t orig_addr, uint16_t max_addr) {
    printf("\n; ========================================================\n");
    printf(";             STATIC ANALYSIS SUMMARY REPORT              \n");
    printf("; ========================================================\n");
    printf("; Memory Address Range      : x%04X - x%04X\n", orig_addr, max_addr - 1);
    printf("; Total Words Processed     : %d\n", stats->total_words);
    printf("; Executable Instructions   : %d (%.1f%%)\n", 
           stats->instructions, (float)stats->instructions * 100.0f / (stats->total_words ? stats->total_words : 1));
    printf(";   - ALU (Arithmetic/Logic): %d\n", stats->alu_ops);
    printf(";   - Memory (Load/Store)   : %d\n", stats->memory_ops);
    printf(";   - Control Flow (BR/JSR) : %d\n", stats->control_ops);
    printf(";   - System Traps (TRAP)   : %d\n", stats->trap_ops);
    printf("; String Data Words (.STRINGZ): %d\n", stats->string_words);
    printf("; Subroutine Invocations    : %d\n", stats->subroutine_count);
    printf("; ========================================================\n");
}