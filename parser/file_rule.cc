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
#include "file_rule.h"
#include "link_rule.h"
#include "immunix.h"

using namespace std;

/* reverse string compare */
static int strrcmp(const char *a, int ta, const char *b, int tb)
{
	while (ta >= 0 && tb >= 0) {
		int res = (int) a[ta--] - (int) b[tb--];
		if (res)
			return res;
	}
	if (ta < tb)
		return -1;
	if (ta > tb)
		return 1;
	return 0;
}

/* compare two optional names in reverse, a NULL name sorts first */
int cmp_opt_name(const char *a, const char *b)
{
	if (!a)
		return b ? -1 : 0;
	if (!b)
		return 1;
	return strrcmp(a, strlen(a), b, strlen(b));
}

file_rule::file_rule(char *name_p, perm32_t perms_p, no_link_t):
	perms_rule_t(AA_CLASS_FILE),
	name(name_p), nt_name(NULL), link(NULL),
	alias_ignore(false),
	pattern_type(pattern_t::Invalid)
{
	perms = perms_p;
	pat.regex = NULL;

	PDEBUG(" Insertion of: (%s)\n", name);
}

file_rule::file_rule(char *name_p, perm32_t perms_p, char *link_name_p,
		     bool subset_p):
	file_rule(name_p, perms_p, no_link_t())
{
	if (perms & AA_LINK_BITS) {
		char *n = strdup(name);
		if (!n) {
			PERROR(_("Memory allocation error."));
			exit(1);
		}
		link = new link_rule(n, perms & AA_LINK_BITS, link_name_p,
				     subset_p);
	} else {
		free(link_name_p);
	}
}

file_rule::file_rule(const file_rule &r):
	perms_rule_t(r),
	name(r.name ? strdup(r.name) : NULL),
	nt_name(r.nt_name ? strdup(r.nt_name) : NULL),
	link(r.link ? rule_cast<link_rule *>(r.link->clone()) : NULL),
	alias_ignore(false),
	/* XXX - need to create copies of the patterns, too */
	pattern_type(r.pattern_type)
{
	if ((r.name && !name) || (r.nt_name && !nt_name)) {
		PERROR(_("Memory allocation error."));
		exit(1);
	}
	pat.regex = NULL;
}

file_rule::~file_rule()
{
	free(name);
	free(nt_name);
	free(pat.regex);
	delete link;
}

bool file_rule::check_x_qualifier(const char *&error)
{
	if (perms & AA_EXEC_BITS) {
		if ((rule_mode == rule_mode_t::DENY) &&
		    (perms & ALL_AA_EXEC_TYPE)) {
			error = _("Invalid perms, in deny rules 'x' must not be preceded by exec qualifier 'i', 'p', or 'u'");
			return false;
		} else if ((rule_mode != rule_mode_t::DENY) &&
			   !(perms & ALL_AA_EXEC_TYPE)) {
			error = _("Invalid perms, 'x' must be preceded by exec qualifier 'i', 'p', or 'u'");
			return false;
		}
	}
	return true;
}

bool file_rule::add_prefix(const prefixes &p, const char *&error)
{
	if (!valid_prefix(p, error))
		return false;

	/* NOTE: file rules can have a prefix applied more than once (an
	 * inner rule prefix plus an enclosing block prefix), so unlike the
	 * generic prefix_rule_t::add_prefix this must tolerate values that
	 * have already been set.
	 */

	/* apply rule mode */
	if (p.rule_mode != rule_mode_t::UNSPECIFIED) {
		if (rule_mode != rule_mode_t::UNSPECIFIED &&
		    rule_mode != p.rule_mode) {
			error = "conflicting mode prefix";
			return false;
		}
		rule_mode = p.rule_mode;
	}

	if (p.priority != 0)
		priority = p.priority;

	if (p.audit != audit_t::UNSPECIFIED) {
		if (audit != audit_t::UNSPECIFIED &&
		    audit != audit_t::IMPLIED &&
		    audit != p.audit) {
			error = "conflicting audit prefix";
			return false;
		}
	}
	/* implied audit modifier */
	if ((p.rule_mode == rule_mode_t::DENY || rule_mode == rule_mode_t::DENY) &&
	    (p.audit.audit == audit_t::FORCE || audit.audit == audit_t::FORCE)) {
		rule_mode = rule_mode_t::DENY;
		audit = audit_t::UNSPECIFIED;
	} else if (p.rule_mode == rule_mode_t::DENY) {
		rule_mode = rule_mode_t::DENY;
		audit = audit_t::IMPLIED;
	} else if (p.audit != audit_t::UNSPECIFIED) {
		audit = p.audit;
	}

	/* apply owner/other masking of permissions */
	if (p.owner == owner_t::SPECIFIED)
		perms &= (AA_USER_PERMS | AA_SHARED_PERMS);
	else if (p.owner == owner_t::NOT)
		perms &= (AA_OTHER_PERMS | AA_SHARED_PERMS);

	/* the link part as written gets the same prefixes */
	if (link && !link->add_prefix(p, error))
		return false;

	/* change_profile rules carry exec bits without an exec qualifier,
	 * so they must not be subject to the x qualifier check
	 */
	if (is_change_profile())
		return true;

	return check_x_qualifier(error);
}

int file_rule::expand_variables(void)
{
	int error = expand_entry_variables(&name);
	if (error)
		return error;
	char **t = target_ptr();
	if (t && *t) {
		error = expand_entry_variables(t);
		if (error)
			return error;
	}

	return 0;
}

static void dump_base_perm_mask(ostream &os, int mask)
{
	if (HAS_MAY_READ(mask))
		os << cod_char_value(cod_t::READ);
	if (HAS_MAY_WRITE(mask))
		os << cod_char_value(cod_t::WRITE);
	if (HAS_MAY_APPEND(mask))
		os << cod_char_value(cod_t::APPEND);
	if (HAS_MAY_LINK(mask))
		os << cod_char_value(cod_t::LINK);
	if (HAS_MAY_LOCK(mask))
		os << cod_char_value(cod_t::LOCK);
	if (HAS_EXEC_MMAP(mask))
		os << cod_char_value(cod_t::MMAP);
	if (HAS_MAY_EXEC(mask))
		os << cod_char_value(cod_t::EXEC);
}

ostream &file_rule::dump(ostream &os)
{
	prefix_rule_t::dump(os);

	os << "file ";

	if (HAS_CHANGE_PROFILE(perms))
		os << "change_profile ";
	if (HAS_EXEC_UNSAFE(perms))
		os << "unsafe ";
	dump_base_perm_mask(os, SHIFT_TO_BASE(perms, AA_USER_SHIFT));
	os << ":";
	dump_base_perm_mask(os, SHIFT_TO_BASE(perms, AA_OTHER_SHIFT));

	if (name)
		os << " " << name;
	else
		os << " <NULL>";

	if (link)
		os << " link: subset=" << link->subset << " "
		   << (link->link_name ? link->link_name : "/**");

	os << "\n";

	return os;
}

/* a NULL string is distinguished from an empty one by a tag */
void dfa_key_add_str(std::string &key, const char *s)
{
	if (!s) {
		key.push_back('\0');
		return;
	}
	key.push_back('\1');
	key.append(s, strlen(s) + 1);
}

void file_rule::dfa_cache_key(std::string &key) const
{
	key.push_back('f');
	dfa_key_add_str(key, name);
	dfa_key_add(key, perms);
	dfa_key_add(key, audit.audit);
	dfa_key_add(key, rule_mode);
	dfa_key_add(key, priority);
	dfa_key_add_str(key, nt_name);
}

int file_rule::cmp(rule_t const &rhs) const
{
	int res = rule_t::cmp(rhs);
	if (res)
		return res;

	file_rule const &r = rule_cast<file_rule const &>(rhs);

	/* link rules share the file rule type, but must not be merged
	 * with file rules
	 */
	if (is_link() != r.is_link())
		return is_link() ? 1 : -1;

	/* change_profile rules must not be merged with other file
	 * rules. Their perms are not compared, and a rule with
	 * change_profile perms is only processed as a change_profile
	 * rule, so the file perms of the other rule would be dropped.
	 * This also keeps the onexec of a change_profile rule from being
	 * compared with a link name.
	 */
	res = (int) is_change_profile() - (int) r.is_change_profile();
	if (res)
		return res;

	/* perms are intentionally not compared so that rules differing
	 * only in permissions can be merged. The x modifiers of rules to
	 * be merged are checked by sort_file_rules()
	 */
	res = cmp_opt_name(target_name(), r.target_name());
	if (res)
		return res;

	if (target_name())
		res = ((int) r.target_subset()) - ((int) target_subset());
	if (res)
		return res;

	if (rule_mode != r.rule_mode)
		return rule_mode < r.rule_mode ? -1 : 1;

	if (audit != r.audit)
		return audit < r.audit ? -1 : 1;

	if (priority != r.priority)
		return r.priority - priority;

	return strrcmp(name, strlen(name), r.name, strlen(r.name));
}

static void debug_base_perm_mask(int mask)
{
	if (HAS_MAY_READ(mask))
		printf("%c", cod_char_value(cod_t::READ));
	if (HAS_MAY_WRITE(mask))
		printf("%c", cod_char_value(cod_t::WRITE));
	if (HAS_MAY_APPEND(mask))
		printf("%c", cod_char_value(cod_t::APPEND));
	if (HAS_MAY_LINK(mask))
		printf("%c", cod_char_value(cod_t::LINK));
	if (HAS_MAY_LOCK(mask))
		printf("%c", cod_char_value(cod_t::LOCK));
	if (HAS_EXEC_MMAP(mask))
		printf("%c", cod_char_value(cod_t::MMAP));
	if (HAS_MAY_EXEC(mask))
		printf("%c", cod_char_value(cod_t::EXEC));
}

/* dump the file rules of a block for -d. parser/tst/test_profile.py
 * parses this output
 */
void debug_file_rules(RuleList &rules)
{
	bool header = false;

	for (rule_t *rule : rules) {
		if (rule->skip() || !rule->is_type(RULE_TYPE_FILE))
			continue;
		file_rule *item = rule_cast<file_rule *>(rule);

		if (!header) {
			printf("--- Entries ---\n");
			header = true;
		}
		printf("Perms:\t");
		if (HAS_CHANGE_PROFILE(item->perms))
			printf(" change_profile");
		if (HAS_EXEC_UNSAFE(item->perms))
			printf(" unsafe");
		debug_base_perm_mask(SHIFT_TO_BASE(item->perms, AA_USER_SHIFT));
		printf(":");
		debug_base_perm_mask(SHIFT_TO_BASE(item->perms, AA_OTHER_SHIFT));

		printf(" priority=%d ", item->priority);
		if (item->name)
			printf("\tName:\t(%s)\n", item->name);
		else
			printf("\tName:\tNULL\n");

		if (item->is_link()) {
			link_rule *l = rule_cast<link_rule *>(item);
			printf("\tlink: subset=%d\t(%s)\n", l->subset, l->link_name ? l->link_name : "/**");
		}
	}
}

static int add_named_transition(Profile *prof, file_rule *entry)
{
	char *name = NULL;

	/* check to see if it is a local transition */
	if (!label_contains_ns(entry->nt_name)) {
		char *sub = strstr(entry->nt_name, "//");
		/* does the subprofile name match the rule */

		if (sub && strlen(prof->name) == (size_t) (sub - entry->nt_name) &&
		    strncmp(prof->name, entry->nt_name, sub - entry->nt_name) == 0 &&
		    strcmp(sub + 2, entry->name) == 0) {
			free(entry->nt_name);
			entry->nt_name = NULL;
			return AA_EXEC_LOCAL >> 10;
		} else if (((entry->perms & AA_USER_EXEC_MODIFIERS) ==
			    SHIFT_PERMS(AA_EXEC_LOCAL, AA_USER_SHIFT)) ||
			   ((entry->perms & AA_OTHER_EXEC_MODIFIERS) ==
			    SHIFT_PERMS(AA_EXEC_LOCAL, AA_OTHER_SHIFT))) {
			if (strcmp(entry->nt_name, entry->name) == 0) {
				free(entry->nt_name);
				entry->nt_name = NULL;
				return AA_EXEC_LOCAL >> 10;
			}
			/* specified as cix so profile name is implicit */
			name = (char *) malloc(strlen(prof->name) + strlen(entry->nt_name)
					       + 3);
			if (!name) {
				PERROR("Memory allocation error\n");
				exit(1);
			}
			sprintf(name, "%s//%s", prof->name, entry->nt_name);
			free(entry->nt_name);
			entry->nt_name = NULL;
		} else {
			/**
			 * pass control of the memory pointed to by nt_name
			 * from entry to add_entry_to_x_table()
			 */
			name = entry->nt_name;
			entry->nt_name = NULL;
		}
	} else {
		/**
		 * pass control of the memory pointed to by nt_name
		 * from entry to add_entry_to_x_table()
		 */
		name = entry->nt_name;
		entry->nt_name = NULL;
	}

	return prof->main_block->rules.add_entry_to_x_table(name);
}

/* resolve the named transition */
void file_rule::post_parse_profile(Profile &prof)
{
	if (nt_name) {
		perm32_t p = 0;
		int n = add_named_transition(&prof, this);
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
}

/* split the link part out into a link rule */
void file_rule::expand_sub_rules(std::list<rule_t *> &sub)
{
	if (!link)
		return;

	link_rule *l = rule_cast<link_rule *>(link->clone());
	l->perms = perms & AA_LINK_BITS;
	sub.push_back(l);

	if (perms & ~AA_LINK_BITS) {
		file_rule *file = new file_rule(*this);
		file->perms = perms & ~AA_LINK_BITS;
		delete file->link;
		file->link = NULL;
		sub.push_back(file);
	}
}

rule_result_t file_rule::gen_policy_re(Profile &prof)
{
	if (!process_dfa_entry(prof.dfa.rules, this))
		return rule_result_t::ERROR;
	return rule_result_t::OK;
}

void file_rule::warn_once(const char *name)
{
	rule_t::warn_once(name, "file rule not enforced");
}

file_rule *do_file_rule(char *id, perm32_t perms, char *link_id, char *nt,
			 bool subset)
{
	file_rule *entry;
	PDEBUG("Matched: tok_id (%s) tok_perms (0x%x)\n", id, perms);
	/* a transition is only supported on exec, link targets are
	 * passed as link_id
	 */
	if (nt && !(perms & AA_EXEC_BITS))
		yyerror(_("transition target specified without exec permissions"));
	entry = new file_rule(id, perms, link_id, subset);
	entry->nt_name = nt;
	PDEBUG("rule.entry: (%s)\n", entry->name);
	return entry;
}
