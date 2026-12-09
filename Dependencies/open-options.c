#ifdef __linux__
// glibc exposes O_PATH only with GNU extensions. Keep that feature macro local.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include "smb2-module/open-options.h"

int amsmb2_open_symlink_flags(void)
{
        return O_PATH | O_NOFOLLOW;
}
#endif
