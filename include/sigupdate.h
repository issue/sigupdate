// SPDX-FileCopyrightText: 2026 Baris Altuncay
// SPDX-License-Identifier: MIT
#ifndef SIGUPDATE_H
#define SIGUPDATE_H

#if defined(_WIN32)
#  define SIGUPDATE_CALL __cdecl
#  if defined(SIGUPDATE_BUILD)
#    define SIGUPDATE_API __declspec(dllexport)
#  elif defined(SIGUPDATE_STATIC)
#    define SIGUPDATE_API
#  else
#    define SIGUPDATE_API __declspec(dllimport)
#  endif
#else
#  define SIGUPDATE_CALL
#  define SIGUPDATE_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* All strings are UTF-8. The functions block, so call them from a worker
   thread. Use one sigupdate from one thread at a time; only
   sigupdate_cancel() may be called from another one. */

typedef struct sigupdate sigupdate;

enum {
    SIGUPDATE_OK = 0,
    SIGUPDATE_NO_UPDATE = 1,       /* the feed has no newer version */
    SIGUPDATE_CANCELLED = 2,
    SIGUPDATE_ERROR_USAGE = -1,    /* wrong argument, or called in the wrong order */
    SIGUPDATE_ERROR_NETWORK = -2,
    SIGUPDATE_ERROR_SIGNATURE = -3, /* the feed or the installer is not what was signed */
    SIGUPDATE_ERROR_FEED = -4,     /* signed, but not a feed for this app */
    SIGUPDATE_ERROR_FILE = -5,     /* the installer could not be written or read */
    SIGUPDATE_ERROR_START = -6     /* the installer could not be started, or the user said no */
};

typedef void(SIGUPDATE_CALL *sigupdate_progress)(void *user, int percent);

/* feed_url:   https address of the feed. Its signature is at the same address
               plus ".sig", the installer in the same folder.
   public_key: base64, from "sigupdate-tool keygen".
   app:        the name in the feed; letters, digits, ".", "_" and "-".
   version:    of the running app, such as "1.2.0".
   folder:     where to put a new folder for the installer, writable only for
               this user. NULL for the temp folder.
   Returns NULL if an argument is wrong. */
SIGUPDATE_API sigupdate *SIGUPDATE_CALL sigupdate_new(const char *feed_url, const char *public_key, const char *app,
                                                      const char *version, const char *folder);
SIGUPDATE_API void SIGUPDATE_CALL sigupdate_free(sigupdate *u);

/* SIGUPDATE_OK if there is a newer version. Deletes an installer from before. */
SIGUPDATE_API int SIGUPDATE_CALL sigupdate_check(sigupdate *u);

/* The version that sigupdate_check() found, else "". Valid until the next check. */
SIGUPDATE_API const char *SIGUPDATE_CALL sigupdate_version(const sigupdate *u);

/* Downloads and checks the installer. progress may be NULL. */
SIGUPDATE_API int SIGUPDATE_CALL sigupdate_download(sigupdate *u, sigupdate_progress progress, void *user);

/* Checks the installer again and starts it. The app should quit afterwards.
   arguments may be NULL. After SIGUPDATE_ERROR_FILE or _SIGNATURE, download
   it again. */
SIGUPDATE_API int SIGUPDATE_CALL sigupdate_install(sigupdate *u, const char *arguments);

/* Ends the running check or download. From then on every check and download
   returns SIGUPDATE_CANCELLED; make a new sigupdate to try again. */
SIGUPDATE_API void SIGUPDATE_CALL sigupdate_cancel(sigupdate *u);

#ifdef __cplusplus
}
#endif

#endif
