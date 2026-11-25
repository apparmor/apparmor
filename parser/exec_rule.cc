/*
 *   Copyright (c) 2026
 *   Canonical Ltd. (All rights reserved)
 *
 *   This program is free software; you can redistribute it and/or
 *   modify it under the terms of version 2 of the GNU General Public
 *   License published by the Free Software Foundation.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, contact Novell, Inc. or Canonical
 *   Ltd.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ostream>

#include "parser.h"
#include "profile.h"
#include "exec_rule.h"
#include "immunix.h"

using namespace std;

ostream &exec_rule::dump(ostream &os)
{
	dump_file(os);
	if (nt_name)
		os << " -> " << nt_name;
	os << "\n";

	return os;
}

void exec_rule::dfa_cache_key(std::string &key) const
{
	file_rule::dfa_cache_key(key);
	key.push_back('x');
	dfa_key_add_str(key, nt_name);
}

static int add_named_transition(Profile &prof, const char *ename,
				perm32_t perms, char *&nt_name)
{
	char *name = NULL;

	/* check to see if it is a local transition */
	if (!label_contains_ns(nt_name)) {
		char *sub = strstr(nt_name, "//");
		/* does the subprofile name match the rule */

		if (sub && strlen(prof.name) == (size_t) (sub - nt_name) &&
		    strncmp(prof.name, nt_name, sub - nt_name) == 0 &&
		    strcmp(sub + 2, ename) == 0) {
			free(nt_name);
			nt_name = NULL;
			return AA_EXEC_LOCAL >> 10;
		} else if (((perms & AA_USER_EXEC_MODIFIERS) ==
			    SHIFT_PERMS(AA_EXEC_LOCAL, AA_USER_SHIFT)) ||
			   ((perms & AA_OTHER_EXEC_MODIFIERS) ==
			    SHIFT_PERMS(AA_EXEC_LOCAL, AA_OTHER_SHIFT))) {
			if (strcmp(nt_name, ename) == 0) {
				free(nt_name);
				nt_name = NULL;
				return AA_EXEC_LOCAL >> 10;
			}
			/* specified as cix so profile name is implicit */
			name = (char *) malloc(strlen(prof.name) + strlen(nt_name)
					       + 3);
			if (!name) {
				PERROR("Memory allocation error\n");
				exit(1);
			}
			sprintf(name, "%s//%s", prof.name, nt_name);
			free(nt_name);
			nt_name = NULL;
		} else {
			/**
			 * pass control of the memory pointed to by nt_name
			 * to add_entry_to_x_table()
			 */
			name = nt_name;
			nt_name = NULL;
		}
	} else {
		/**
		 * pass control of the memory pointed to by nt_name
		 * to add_entry_to_x_table()
		 */
		name = nt_name;
		nt_name = NULL;
	}

	return prof.main_block->rules.add_entry_to_x_table(name);
}

void resolve_named_transition(Profile &prof, const char *name,
			      perm32_t &perms, char *&nt_name)
{
	perm32_t p = 0;

	if (!nt_name)
		return;

	int n = add_named_transition(prof, name, perms, nt_name);
	if (!n) {
		PERROR("Profile %s has too many specified profile transitions.\n", prof.name);
		exit(1);
	}
	/* n is bounded by AA_EXEC_COUNT (currently 16)
	 * and that the shifts will therefore never overflow */
	if (perms & AA_USER_EXEC)
		p |= SHIFT_PERMS(n << 10, AA_USER_SHIFT);
	if (perms & AA_OTHER_EXEC)
		p |= SHIFT_PERMS(n << 10, AA_OTHER_SHIFT);
	perms = ((perms & ~AA_ALL_EXEC_MODIFIERS) |
		 (p & AA_ALL_EXEC_MODIFIERS));
}

/* resolve the named transition */
void exec_rule::post_parse_profile(Profile &prof)
{
	resolve_named_transition(prof, name, perms, nt_name);
}
