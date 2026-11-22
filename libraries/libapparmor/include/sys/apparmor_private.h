/*
 * Copyright 2014 Canonical Ltd.
 *
 * The libapparmor library is licensed under the terms of the GNU
 * Lesser General Public License, version 2.1. Please see the file
 * COPYING.LGPL.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _SYS_APPARMOR_PRIVATE_H
#define _SYS_APPARMOR_PRIVATE_H	1

#include <stdio.h>
#include <stdint.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

int _aa_is_blacklisted(const char *name);

void _aa_autofree(void *p);
void _aa_autoclose(int *fd);
void _aa_autofclose(FILE **f);

int _aa_asprintf(char **strp, const char *fmt, ...);

int _aa_dirat_for_each(int dirfd, const char *name, void *data,
		       int (* cb)(int, const char *, struct stat *, void *));
int _aa_overlaydirat_for_each(int dirfd[], int n, void *data,
			int (* cb)(int, const char *, struct stat *, void *));
int _aa_overlaydirat_for_each2(int dirfd[], const char *file[], int n,
			       void *data,
			       int (* cb)(int, const char *, struct stat *, void *));

#define COMPR_USER_HDR_VERSION 1

struct compr_user_header {
	uint8_t version;
	uint8_t compress_level;
	uint8_t padding[6];	/* force 8-byte alignment */
} __attribute__((packed, aligned(8)));

size_t _aa_compressed_cache_offset(const char *buf, size_t size);
size_t _aa_strip_compressed_cache_header(const char **buf, size_t *size);

#ifdef __cplusplus
}
#endif

#endif	/* sys/apparmor_private.h */
