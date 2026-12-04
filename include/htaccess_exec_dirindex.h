#ifndef HTACCESS_EXEC_DIRINDEX_H
#define HTACCESS_EXEC_DIRINDEX_H

#include "htaccess_directive.h"
#include "ls.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Execute DirectoryIndex directive.
 * Checks each filename in the list for existence in target_dir,
 * sets internal redirect to the first existing file.
 *
 * @param target_dir  The directory path to check files in.
 * @return 1 when an index file is found, 0 when no index file matches,
 *         LSI_ERROR on error.
 */
int exec_directory_index(lsi_session_t *session, const htaccess_directive_t *dir,
                         const char *target_dir);

/**
 * Check whether @p uri contains a strict PHP-script prefix followed by '/'
 * (e.g. /remote.php/dav/files/labadmin/ or /index.php/foo) that resolves to an
 * existing regular file under @p doc_root. Only the default OLS `.php` script
 * extension is matched so static suffixes such as `.phps` still hit fallback/404.
 * Returns 1 if an existing PHP PATH_INFO prefix is found (setting @p
 * out_prefix_len to the matched URI byte length when non-NULL), 0 otherwise.
 */
int htaccess_uri_resolves_php_path_info(lsi_session_t *session, const char *doc_root,
                                        int doc_root_len, const char *uri, int uri_len,
                                        int *out_prefix_len);

#ifdef __cplusplus
}
#endif

#endif /* HTACCESS_EXEC_DIRINDEX_H */
