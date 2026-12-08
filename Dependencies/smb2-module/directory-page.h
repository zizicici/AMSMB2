#ifndef AMSMB2_DIRECTORY_PAGE_H
#define AMSMB2_DIRECTORY_PAGE_H

#include <stdint.h>

struct smb2_context;
struct smb2dir;
struct smb2_query_directory_reply;

uint32_t amsmb2_directory_page_size(struct smb2_context *smb2);
int amsmb2_decode_directory_page(struct smb2_context *smb2,
                                 const struct smb2_query_directory_reply *reply,
                                 struct smb2dir **page);
#endif
