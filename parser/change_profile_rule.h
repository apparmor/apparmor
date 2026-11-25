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
#ifndef __AA_CHANGE_PROFILE_RULE_H
#define __AA_CHANGE_PROFILE_RULE_H

#include <stdlib.h>
#include <string.h>

#include "file_rule.h"

/*
 * A change_profile rule allows changing to the profile(s) matching name.
 * With an onexec condition it also allows changing profile on exec of a
 * file matching onexec, and the exec bits record whether the exec is
 * unsafe.
 *
 * change_profile is mediated by the file class, so change_profile rules
 * share the file rule type and are sorted, merged, aliased and debug
 * dumped along with file rules, but they are never merged with a file
 * rule (see kind()).
 */
class change_profile_rule: public file_rule {
public:
	char *onexec;

	change_profile_rule(char *name_p, perm32_t perms_p, char *onexec_p):
		file_rule(name_p, perms_p | AA_CHANGE_PROFILE, no_parts_t()),
		onexec(onexec_p) { }
	change_profile_rule(const change_profile_rule &r):
		file_rule(r, no_parts_t()),
		onexec(r.onexec ? strdup(r.onexec) : NULL)
	{
		if (r.onexec && !onexec) {
			PERROR(_("Memory allocation error."));
			exit(1);
		}
	}
	virtual ~change_profile_rule() override { free(onexec); }

	rule_t* clone() const override { return new change_profile_rule(*this); }

	file_kind_t kind(void) const override
	{
		return file_kind_t::CHANGE_PROFILE;
	}

	char **target_ptr(void) override { return &onexec; }
	const char *target_name(void) const override { return onexec; }

	void dfa_cache_key(std::string &key) const override
	{
		file_rule::dfa_cache_key(key);
		key.push_back('c');
		dfa_key_add_str(key, onexec);
	}

	ostream &dump(ostream &os) override;
	rule_result_t gen_policy_re(Profile &prof) override;
};

#endif /* __AA_CHANGE_PROFILE_RULE_H */
