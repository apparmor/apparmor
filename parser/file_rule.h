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
class exec_rule;

/* the rule types sharing the file rule type, in sort order */
enum class file_kind_t { FILE, EXEC, LINK, CHANGE_PROFILE };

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
	/* the link and exec parts of a file rule with link or exec
	 * permissions, as written. They are split out by
	 * expand_sub_rules(), taking their permissions from the file rule
	 */
	link_rule *link;
	exec_rule *exec;

	bool alias_ignore;	/* ignore for alias processing */

	pattern_t pattern_type;
	struct cod_pattern pat;

	/* a file rule, with link permissions in @perms_p, has a link part
	 * to @link_name_p (any path if NULL). With exec permissions it
	 * has an exec part, with the named transition @nt_name_p.
	 */
	file_rule(char *name_p, perm32_t perms_p, char *link_name_p = NULL,
		  bool subset_p = false, char *nt_name_p = NULL);
	file_rule(const file_rule &r);
	virtual ~file_rule() override;

	/* the pattern/regex is not copied */
	rule_t* clone() const override { return new file_rule(*this); }

	/* exec, link and change_profile rules share the file rule type,
	 * see exec_rule, link_rule and change_profile_rule
	 */
	virtual file_kind_t kind(void) const { return file_kind_t::FILE; }
	bool is_link(void) const { return kind() == file_kind_t::LINK; }
	bool is_change_profile(void) const
	{
		return kind() == file_kind_t::CHANGE_PROFILE;
	}

	/* the second name of a rule type sharing the file rule type (link
	 * target, onexec), used for comparing and aliasing rules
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
	/* add_prefix() without the x qualifier check, for the link and
	 * exec parts whose permissions are taken from the file rule
	 */
	bool apply_prefix(const prefixes &p, const char *&error);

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
	/* for rule types sharing the file rule type, and the rules split
	 * out of a file rule: no link or exec part
	 */
	struct no_parts_t { };
	file_rule(char *name_p, perm32_t perms_p, no_parts_t);
	file_rule(const file_rule &r, no_parts_t);

	/* dump the prefixes, perms and name, without a newline */
	void dump_file(ostream &os);

	void warn_once(const char *name) override;
};

file_rule *do_file_rule(char *id, perm32_t perms, char *link_id, char *nt,
			 bool subset);
void debug_file_rules(RuleList &rules);
bool process_dfa_entry(aare_rules *dfarules, file_rule *entry);

#endif /* __AA_FILE_RULE_H */
