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

#include <string>

#include "immunix.h"
#include "parser.h"
#include "rule.h"
#include "policydb.h"

class aare_rules;

/* rule_type for file rules */
#define RULE_TYPE_FILE		(RULE_TYPE_CLASS + AA_CLASS_FILE)

class Profile;
class link_rule;

/* compare two optional names in reverse, a NULL name sorts first */
int cmp_opt_name(const char *a, const char *b);

/* append values to a dfa cache key, see file_rule::dfa_cache_key() */
void dfa_key_add_str(std::string &key, const char *s);
template <typename T>
void dfa_key_add(std::string &key, const T &val)
{
	key.append((const char *) &val, sizeof(val));
}

class file_rule: public perms_rule_t {
public:
	char *name;
	char *nt_name;
	/* the link part of a file rule with link permissions, as written.
	 * It is split out by expand_sub_rules()
	 */
	link_rule *link;

	bool alias_ignore;	/* ignore for alias processing */

	pattern_t pattern_type;
	struct cod_pattern pat;

	/* a file rule, with link permissions in @perms_p, has a link part
	 * to @link_name_p (any path if NULL)
	 */
	file_rule(char *name_p, perm32_t perms_p, char *link_name_p = NULL,
		  bool subset_p = false);
	file_rule(const file_rule &r);
	virtual ~file_rule() override;

	/* the pattern/regex is not copied */
	rule_t* clone() const override { return new file_rule(*this); }

	bool is_change_profile(void) const
	{
		return (perms & AA_CHANGE_PROFILE) != 0;
	}

	/* link rules share the file rule type, see link_rule */
	virtual bool is_link(void) const { return false; }

	/* the second name of a rule type sharing the file rule type (link
	 * target, onexec), used for comparing, aliasing and hashing rules
	 */
	virtual char **target_ptr(void) { return NULL; }
	virtual const char *target_name(void) const { return NULL; }
	virtual bool target_subset(void) const { return false; }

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

	/* Append everything that affects the dfa generated for the rule
	 * to key. The key of a profile's file rules addresses and
	 * validates the dfa cache. Rule types sharing the file rule type
	 * must extend it with a tag and their own fields, so that rules
	 * of different types never produce the same key.
	 */
	virtual void dfa_cache_key(std::string &key) const;

protected:
	/* for rule types sharing the file rule type, no link part */
	struct no_link_t { };
	file_rule(char *name_p, perm32_t perms_p, no_link_t);

	void warn_once(const char *name) override;
};

file_rule *do_file_rule(char *id, perm32_t perms, char *link_id, char *nt,
			 bool subset);
void debug_file_rules(RuleList &rules);
bool process_dfa_entry(aare_rules *dfarules, file_rule *entry);

#endif /* __AA_FILE_RULE_H */
