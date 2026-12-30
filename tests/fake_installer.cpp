// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#include <fstream>

// Writes its second argument to the file named by the first.
int main(int argc, char **argv)
{
    if (argc != 3)
        return 1;
    std::ofstream(argv[1]) << argv[2];
    return 0;
}
