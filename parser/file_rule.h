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
#ifndef __AA_FILE_RULE_H
#define __AA_FILE_RULE_H

#include "immunix.h"
#include "parser.h"
#include "rule.h"
#include "policydb.h"

class aare_rules;

/* rule_type for file rules */
#define RULE_TYPE_FILE		(RULE_TYPE_CLASS + AA_CLASS_FILE)

class Profile;

class file_rule: public perms_rule_t {
public:
	char *name;
	union {
		char *link_name;
		char *onexec;
	};
	char *nt_name;

	bool alias_ignore;	/* ignore for alias processing */
	bool subset;

	pattern_t pattern_type;
	struct cod_pattern pat;

	file_rule(char *name_p, perm32_t perms_p, char *link_name_p);
	file_rule(const file_rule &r);
	virtual ~file_rule() override
	{
		free(name);
		/* link_name and onexec are a union, free once */
		free(link_name);
		free(nt_name);
		free(pat.regex);
	};

	/* the pattern/regex is not copied */
	rule_t* clone() const override { return new file_rule(*this); }

	bool is_change_profile(void) const
	{
		return (perms & AA_CHANGE_PROFILE) != 0;
	}

	/* link rules share the file rule type, see link_rule */
	virtual bool is_link(void) const { return false; }

	bool valid_prefix(const prefixes &p, const char *&error) override
	{
		/* file rules support all prefixes: priority, audit,
		 * allow/deny/prompt, and owner
		 */
		(void) p;
		(void) error;
		return true;
	};

	/* file rules apply owner by masking permissions and need the
	 * x qualifier check, so override the generic prefix handling.
	 */
	bool add_prefix(const prefixes &p, const char *&error) override;

	bool check_x_qualifier(const char *&error);

	ostream &dump(ostream &os) override;
	int expand_variables(void) override;
	void post_parse_profile(Profile &prof) override;
	void expand_sub_rules(std::list<rule_t *> &sub) override;
	rule_result_t gen_policy_re(Profile &prof) override;

	bool is_mergeable(void) override { return true; }
	int cmp(rule_t const &rhs) const override;

protected:
	void warn_once(const char *name) override;
};

file_rule *do_file_rule(char *id, perm32_t perms, char *link_id, char *nt);
void debug_file_rules(RuleList &rules);
bool process_dfa_entry(aare_rules *dfarules, file_rule *entry);

#endif /* __AA_FILE_RULE_H */
