/* Compile the pinned implementation once, alongside these accessors for
 * its private page decoder. This keeps reparse types, timestamps, validation
 * and name ownership identical to smb2_opendir_async. */
#include "libsmb2/lib/libsmb2.c"
#include "smb2-module/directory-page.h"

uint32_t amsmb2_directory_page_size(struct smb2_context *smb2)
{
        return smb2_query_directory_length(smb2);
}

int amsmb2_decode_directory_page(struct smb2_context *smb2,
                                 const struct smb2_query_directory_reply *reply,
                                 struct smb2dir **page)
{
        struct smb2dir *dir;
        struct smb2_iovec vec = {0};
        int rc;

        if (!reply || !reply->output_buffer || !reply->output_buffer_length) {
                return -EIO;
        }
        dir = calloc(1, sizeof(*dir));
        if (!dir) {
                return -ENOMEM;
        }
        vec.buf = reply->output_buffer;
        vec.len = reply->output_buffer_length;
        rc = decode_dirents(smb2, dir, &vec);
        if (rc < 0) {
                free_smb2dir(smb2, dir);
                return rc;
        }
        dir->current_entry = dir->entries;
        *page = dir;
        return 0;
}
