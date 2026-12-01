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
#ifndef __AA_EXEC_RULE_H
#define __AA_EXEC_RULE_H

#include <stdlib.h>
#include <string.h>

#include "file_rule.h"

/*
 * An exec rule allows executing files matching name. The exec qualifier
 * in perms selects the transition. A named transition, to the profile
 * nt_name, is resolved into an index of the profile's x table, stored
 * in the exec modifiers of perms, by post_parse_profile().
 *
 * Exec rules are mediated by the file class, so they share the file rule
 * type and are sorted, merged, aliased and debug dumped along with file
 * rules, but they are never merged with a file rule (see kind()). The
 * x qualifiers of merged exec rules must be consistent, see
 * block_rules::sort_file_rules().
 *
 * An exec rule is either created as an exec rule, or is implied by a
 * file rule with exec permissions, see file_rule::expand_sub_rules()
 */
class exec_rule: public file_rule {
public:
	char *nt_name;

	exec_rule(char *name_p, perm32_t perms_p, char *nt_name_p):
		file_rule(name_p, perms_p, no_parts_t()),
		nt_name(nt_name_p) { }
	exec_rule(const exec_rule &r):
		file_rule(r, no_parts_t()),
		nt_name(r.nt_name ? strdup(r.nt_name) : NULL)
	{
		if (r.nt_name && !nt_name) {
			PERROR(_("Memory allocation error."));
			exit(1);
		}
	}
	virtual ~exec_rule() override { free(nt_name); }

	rule_t* clone() const override { return new exec_rule(*this); }

	file_kind_t kind(void) const override { return file_kind_t::EXEC; }

	ostream &dump(ostream &os) override;
	void post_parse_profile(Profile &prof) override;
	void dfa_cache_key(std::string &key) const override;
};

/* resolve the named transition @nt_name, of an exec of @name, into the
 * exec modifiers of @perms. @nt_name is consumed and set to NULL.
 */
void resolve_named_transition(Profile &prof, const char *name,
			      perm32_t &perms, char *&nt_name);

#endif /* __AA_EXEC_RULE_H */
