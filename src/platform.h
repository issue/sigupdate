// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#pragma once

#include "client.h"

bool fetchUrl(const std::string &url, const Sink &sink, const std::atomic<bool> &cancelled);
// Starts the file if it still has this hash. A SIGUPDATE_ result.
int startInstaller(const std::filesystem::path &path, const std::string &sha512, const std::string &arguments);
