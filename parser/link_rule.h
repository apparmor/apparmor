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
#ifndef __AA_LINK_RULE_H
#define __AA_LINK_RULE_H

#include <stdlib.h>
#include <string.h>

#include "file_rule.h"

/*
 * A link rule mediates creating a hard link at name, to link_name (any
 * path if NULL). With subset, the permissions of the link must be a
 * subset of the permissions of its target.
 *
 * Link rules are mediated by the file class, so they share the file rule
 * type and are sorted, merged, aliased and debug dumped along with file
 * rules, but they are never merged with a file rule (see kind()).
 *
 * A link rule is either written as a link rule, or is implied by a file
 * rule with link permissions, see file_rule::expand_sub_rules()
 */
class link_rule: public file_rule {
public:
	char *link_name;
	bool subset;

	link_rule(char *name_p, perm32_t perms_p, char *link_name_p,
		  bool subset_p):
		file_rule(name_p, perms_p, no_parts_t()),
		link_name(link_name_p), subset(subset_p) { }
	link_rule(const link_rule &r):
		file_rule(r, no_parts_t()),
		link_name(r.link_name ? strdup(r.link_name) : NULL),
		subset(r.subset)
	{
		if (r.link_name && !link_name) {
			PERROR(_("Memory allocation error."));
			exit(1);
		}
	}
	virtual ~link_rule() override { free(link_name); }

	rule_t* clone() const override { return new link_rule(*this); }

	file_kind_t kind(void) const override { return file_kind_t::LINK; }
	char **target_ptr(void) override { return &link_name; }
	const char *target_name(void) const override { return link_name; }
	bool target_subset(void) const override { return subset; }

	void dfa_cache_key(std::string &key) const override
	{
		file_rule::dfa_cache_key(key);
		key.push_back('l');
		dfa_key_add_str(key, link_name);
		dfa_key_add(key, subset);
	}

	ostream &dump(ostream &os) override;
	rule_result_t gen_policy_re(Profile &prof) override;
};

#endif /* __AA_LINK_RULE_H */
