#ifndef PULSAR_UART_H
#define PULSAR_UART_H

void uart_putc(char c);
void uart_puts(const char *s);
int  uart_getc(void);          /* blocking read (board build) */
int  uart_try_getc(void);      /* non-blocking read, -1 if none (board build) */

#endif
