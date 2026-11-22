#ifndef __AA_LIB_H_
#define __AA_LIB_H_

#include <stddef.h>  // for size_t

#include <sys/apparmor_private.h>

struct stat;

#define autofree __attribute((cleanup(_aa_autofree)))
#define autoclose __attribute((cleanup(_aa_autoclose)))
#define autofclose __attribute((cleanup(_aa_autofclose)))

#define asprintf _aa_asprintf

int dirat_for_each(int dirfd, const char *name, void *data,
		   int (* cb)(int, const char *, struct stat *, void *));
int overlaydirat_for_each(int dirfd[], const char *file[], int n, void *data,
			  int (* cb)(int, const char *, struct stat *, void *));

int isodigit(char c);
long strntol(const char *str, const char **endptr, int base, long maxval,
	     size_t n);
int strn_escseq(const char **pos, const char *chrs, size_t n);
int str_escseq(const char **pos, const char *chrs);

int write_compressed_with_user_header(int fd, const char *compressed,
				      size_t compressed_size,
				      uint8_t compress_level);

#endif /* __AA_LIB_H_ */
