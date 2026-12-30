// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include <sigupdate.h>

#include <stdio.h>

static void SIGUPDATE_CALL show(void *user, int percent)
{
    (void)user;
    printf("\r%d %%", percent);
}

int main(int argc, char **argv)
{
    sigupdate *u;
    int result;

    if (argc != 5) {
        printf("example FEEDURL PUBLICKEY APP VERSION\n");
        return 2;
    }
    u = sigupdate_new(argv[1], argv[2], argv[3], argv[4], NULL);
    if (!u) {
        printf("Wrong arguments\n");
        return 2;
    }
    result = sigupdate_check(u);
    if (result == SIGUPDATE_OK) {
        printf("Version %s is out\n", sigupdate_version(u));
        result = sigupdate_download(u, show, NULL);
        printf("\n");
    }
    if (result == SIGUPDATE_OK)
        result = sigupdate_install(u, NULL);
    printf("Result: %d\n", result);
    sigupdate_free(u);
    return result < 0;
}
