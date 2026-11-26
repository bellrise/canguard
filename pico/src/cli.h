#ifndef CLI_H
#define CLI_H

/* Start the USB console and poll input without blocking CAN reception. */
void cli_init(void);
void cli_poll(void);
/* Suspend the prompt while logging; cli_poll restores the edited line. */
void cli_printf(const char *format, ...) __attribute__((format(printf, 1, 2)));

#endif
