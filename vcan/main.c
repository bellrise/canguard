/* Test software for CANguard.
   Copyright (c) 2026 bellrise */

#include <canguard.h>
#include <stdio.h>

int main()
{
        printf("keyshare    %ld\n", sizeof(struct canguard_keyshare));
        printf("keysign     %ld\n", sizeof(struct canguard_keysign));
}
