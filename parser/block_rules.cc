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
 *   along with this program; if not, contact Canonical Ltd.
 */

#include "block_rules.h"
#include "profile.h"
#include "file_rule.h"

#include <algorithm>
#include <iterator>

void block_rules::add_entry(file_rule *entry)
{
	/* file rules have always been prepended, and the dfa is
	 * generated in rule order, so keep doing so.
	 */
	rule_ents.push_front(entry);
	if (entry->uses_prompt())
		uses_prompt_rules = true;
}

void block_rules::add_rule(rule_t *entry)
{
	rule_ents.push_back(entry);
	if (entry->uses_prompt())
		uses_prompt_rules = true;
}

void block_rules::add_rlimit(const char *id, const char *in_value, const char *unit)
{
	rlim_t value = RLIM_INFINITY;
	long long tmp;
	char *end;

	int limit = get_rlimit(id);
	if (limit == -1)
		yyerror("INVALID RLIMIT '%s'\n", id);

	if (strcmp(in_value, "infinity") == 0) {
		value = RLIM_INFINITY;
	} else {
		const char *kb = "KB";
		const char *mb = "MB";
		const char *gb = "GB";

		tmp = strtoll(in_value, &end, 0);
		switch (limit) {
		case RLIMIT_CPU:
			if (!end || in_value == end || tmp < 0)
				yyerror("RLIMIT '%s' invalid value %s\n", id, in_value);
			tmp = convert_time_units(tmp, SECONDS_P_MS, unit);
			if (tmp == -1LL)
				yyerror("RLIMIT '%s %s' < minimum value of 1s\n", id, in_value);
			else if (tmp < 0LL)
				yyerror("RLIMIT '%s' invalid value %s\n", id, in_value);
			if (!unit)
				pwarn(WARN_MISSING, _("RLIMIT 'cpu' no units specified using default units of seconds\n"));
			value = tmp;
			break;
#ifdef RLIMIT_RTTIME
		case RLIMIT_RTTIME:
			/* RTTIME is measured in microseconds */
			if (!end || in_value == end || tmp < 0)
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit ? unit : "");
			tmp = convert_time_units(tmp, 1LL, unit);
			if (tmp < 0LL)
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit ? unit : "");
			if (!unit)
				pwarn(WARN_MISSING, _("RLIMIT 'rttime' no units specified using default units of microseconds\n"));
			value = tmp;
			break;
#endif
		case RLIMIT_NOFILE:
		case RLIMIT_NPROC:
		case RLIMIT_LOCKS:
		case RLIMIT_SIGPENDING:
#ifdef RLIMIT_RTPRIO
		case RLIMIT_RTPRIO:
#endif
			if (!end || in_value == end || unit || tmp < 0)
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit ? unit : "");
			value = tmp;
			break;
#ifdef RLIMIT_NICE
		case RLIMIT_NICE:
			if (!end || in_value == end || unit)
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit ? unit : "");
			if (tmp < -20 || tmp > 19)
				yyerror("RLIMIT '%s' out of range (-20 .. 19) %lld\n", id, tmp);
			value = tmp + 20;
			break;
#endif
		case RLIMIT_FSIZE:
		case RLIMIT_DATA:
		case RLIMIT_STACK:
		case RLIMIT_CORE:
		case RLIMIT_RSS:
		case RLIMIT_AS:
		case RLIMIT_MEMLOCK:
		case RLIMIT_MSGQUEUE:
			if (in_value == end || tmp < 0)
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit ? unit : "");
			if (!unit) {
				; /* use default of bytes */
			} else if (strstr(kb, unit) == kb) {
				tmp *= 1024;
			} else if (strstr(mb, unit) == mb) {
				tmp *= 1024*1024;
			} else if (strstr(gb, unit) == gb) {
				tmp *= 1024*1024*1024;
			} else {
				yyerror("RLIMIT '%s' invalid value %s %s\n", id, in_value, unit);
			}
			value = tmp;
			break;
		default:
			yyerror("Unknown RLIMIT %s\n", id);
		}
	}
	rlimits.specified |= 1 << limit;
	rlimits.limits[limit] = value;
}

void block_rules::add_capabilities(struct prefixes prefix, uint64_t cap)
{
	/* priority is not supported on capability rules but this is
	 * currently not enforced */
	// if (prefix.priority != 0)
	// 	yyerror(_("priority prefix not allowed on capability rules"));

	if (prefix.owner != owner_t::UNSPECIFIED)
		yyerror(_("owner conditional not allowed on capability rules"));
	if (prefix.rule_mode == rule_mode_t::PROMPT)
		yyerror(_("prompt prefix not allowed on capability rules"));

	if (prefix.rule_mode == rule_mode_t::DENY && prefix.audit == audit_t::FORCE) {
		caps.deny |= cap;
	} else if (prefix.rule_mode == rule_mode_t::DENY) {
		caps.deny |= cap;
		caps.quiet |= cap;
	} else {
		caps.allow |= cap;
		if (prefix.audit != audit_t::UNSPECIFIED)
			caps.audit |= cap;
	}

}

void block_rules::add_compat_net(const network_rule *entry)
{
	/* there is no need to generate compat_net since rules are
	 * already stored in policydb */
	if (features_supports_network_policydb)
		return;

	if (entry->allow) {
		size_t i;
		if (!net.alloc_net_table())
			yyerror(_("Memory allocation error."));
		for (i = 0; i < get_af_max(); i++) {
			net.allow[i] |= entry->allow[i];
			net.audit[i] |= entry->audit[i];
			net.deny[i] |= entry->deny[i];
			net.quiet[i] |= entry->quiet[i];
		}
	}

}

void block_rules::merge_compat_rules(const block_rules *b)
{
	if (!b)
		return;

	caps.allow |= b->caps.allow;
	caps.audit |= b->caps.audit;
	caps.deny |= b->caps.deny;
	caps.quiet |= b->caps.quiet;

	if (rlimits.specified & b->rlimits.specified) {
		PERROR(_("Cannot merge rlimits, more than one value specified for a single rlimit\n"));
		exit(1);
	}
	rlimits.specified |= b->rlimits.specified;
	for (int i = 0; i <  RLIMIT_NLIMITS; i++) {
		if (b->rlimits.limits[i])
			rlimits.limits[i] = b->rlimits.limits[i];
	}

	/* add already does merge due to the nature of compat_net */
	add_compat_net(&(b->net));
	uses_prompt_rules = uses_prompt_rules || b->uses_prompt_rules;
}

void block_rules::merge_block_rules(block_rules *b)
{
	if (!b)
		return;

	for (rule_t *rule : b->rule_ents) {
		rule_ents.push_back(rule);
	}
	b->rule_ents.clear();

	bool is_empty = std::all_of(exec_table, exec_table + AA_EXEC_COUNT,
				    [](char* ptr) { return ptr == NULL; });
	if (!is_empty) {
		PERROR("Invalid condition, exec_table should be empty");
		exit(1);
	}
	for (int i = (AA_EXEC_LOCAL >> 10) + 1; i < AA_EXEC_COUNT; i++)
		exec_table[i] = b->exec_table[i];

	merge_compat_rules(b);
}

/* sort the file rules into merge order and move them to the front of
 * the rule list, as the dfa is generated in rule order. Then check that
 * rules that will be merged have consistent x modifiers.
 */
int block_rules::sort_file_rules(const char *profname)
{
	RuleList files;

	for (RuleList::iterator i = rule_ents.begin(); i != rule_ents.end(); ) {
		RuleList::iterator next = std::next(i);
		if ((*i)->is_type(RULE_TYPE_FILE) && !(*i)->skip())
			files.splice(files.end(), rule_ents, i);
		i = next;
	}
	files.sort([](rule_t *lhs, rule_t *rhs) { return *lhs < *rhs; });
	RuleList::iterator end = rule_ents.begin();
	rule_ents.splice(rule_ents.begin(), files);

	/* check for merged x consistency */
	RuleList::iterator i = rule_ents.begin();
	if (i == end)
		return 0;
	file_rule *cur = rule_cast<file_rule *>(*i);
	perm32_t perms = cur->perms;
	for (i++; i != end; i++) {
		file_rule *next = rule_cast<file_rule *>(*i);
		if (cur->cmp(*next) != 0) {
			cur = next;
			perms = cur->perms;
			continue;
		}
		if (!is_merged_x_consistent(perms, next->perms)) {
			PERROR(_("profile %s: has merged rule %s with conflicting x modifiers\n"),
			       profname, cur->name);
			return -1;
		}
		perms |= next->perms;
	}

	return 0;
}

static bool comp(rule_t *lhs, rule_t *rhs)
{
	return (*lhs < *rhs);
}

int block_rules::merge_rule_t(void)
{
	int count = 0;
	std::vector<rule_t *> table;

	for (rule_t *rule : rule_ents) {
		if (rule->is_mergeable() && !rule->skip())
			table.push_back(rule);
	}
	if (table.size() < 2)
		return 0;
	std::sort(table.begin(), table.end(), comp);
	unsigned long n = table.size();
	for (unsigned long i = 0, j = 1; j < n; j++) {
		if (table[j]->skip())
			continue;
		if (table[i]->cmp(*table[j]) == 0) {
			if (table[i]->merge(*table[j]))
				count++;
			continue;
		}
		i = j;
	}

	return count;
}

int block_rules::merge_duplicated_rules(const char *profname)
{
	int file = 0, rule;

	if (!(parseopts.control & CONTROL_RULE_MERGE))
		return 0;

	if (sort_file_rules(profname))
		return -1;

	rule = merge_rule_t();
	if (rule < 0)
		return rule;

	if (parseopts.dump & DUMP_RULE_MERGE) {
		for (rule_t *r : rule_ents) {
			/* only count merged rules, not expanded ones */
			if (r->removed_by && r->is_type(RULE_TYPE_FILE))
				file++;
		}
		fprintf(stderr, "RULE MERGE: deleted %d file rules, %d rules\n", file, rule - file);
	}

	return rule;
}

int block_rules::process_variables(void)
{
	int error;

	for (rule_t *rule : rule_ents) {
		if (rule->skip())
			continue;
		error = rule->expand_variables();
		if (error)
			return error;
	}

	return 0;
}

process_result_t block_rules::post_process(Profile *prof)
{
	/* file rules go into the file dfa, generate them first */
	for (rule_t *rule : rule_ents) {
		if (rule->skip() || !rule->is_type(RULE_TYPE_FILE))
			continue;
		if (rule->gen_policy_re(*prof) == rule_result_t::ERROR)
			return process_result_t::REGEX_ERR;
	}

	for (rule_t *rule : rule_ents) {
		if (rule->skip() || rule->is_type(RULE_TYPE_FILE))
			continue;
		if (rule->gen_policy_re(*prof) == rule_result_t::ERROR)
			return process_result_t::POLICYDB_ERR;
	}

	return process_result_t::SUCCESS;
}

int block_rules::post_parse_profile(Profile *prof)
{
	for (rule_t *rule : rule_ents) {
		if (rule->skip())
			continue;
		rule->post_parse_profile(*prof);
	}
	return post_parse_profile_file(prof);
}

void block_rules::add_implied_rules(Profile *prof)
{
	for (rule_t *rule : rule_ents) {
		if (rule->skip())
			continue;
		rule->add_implied_rules(*prof);
	}
}

void block_rules::expand_sub_rules(void)
{
	for (RuleList::iterator i = rule_ents.begin(); i != rule_ents.end(); i++) {
		RuleList sub;

		if ((*i)->skip())
			continue;
		(*i)->expand_sub_rules(sub);
		if (sub.empty())
			continue;
		for (rule_t *r : sub) {
			r->flags |= rule_flags_t::IMPLIED;
			r->expanded_from = *i;
		}
		(*i)->flags |= (rule_flags_t::SUB | rule_flags_t::DELETED);
		/* the sub rules are visited next, and do not expand further */
		rule_ents.splice(std::next(i), sub);
	}
}

int block_rules::add_entry_to_x_table(char *name)
{
	for (int i = (AA_EXEC_LOCAL >> 10) + 1; i < AA_EXEC_COUNT; i++) {
		if (!exec_table[i]) {
			exec_table[i] = name;
			return i;
		} else if (strcmp(exec_table[i], name) == 0) {
			/* name already in table */
			free(name);
			return i;
		}
	}
	free(name);
	return 0;
}

bool block_rules::add_proc_access(const char *rule)
{
	/* FIXME: should use @{PROC}/@{PID}/attr/{apparmor/,}{current,exec} */
	file_rule *new_ent;
	/* allow probe for new interfaces */
	char *buffer = strdup("/proc/*/attr/apparmor/");
	if (!buffer) {
		PERROR("Memory allocation error\n");
		return false;
	}
	new_ent = new file_rule(buffer, AA_MAY_READ, NULL);
	add_entry(new_ent);

	/* allow probe if apparmor is enabled for the old interface */
	buffer = strdup("/sys/module/apparmor/parameters/enabled");
	if (!buffer) {
		PERROR("Memory allocation error\n");
		return false;
	}
	new_ent = new file_rule(buffer, AA_MAY_READ, NULL);
	add_entry(new_ent);

	/* allow setting on new and old interfaces */
	buffer = strdup(rule);
	if (!buffer) {
		PERROR("Memory allocation error\n");
		return false;
	}
	new_ent = new file_rule(buffer, AA_MAY_WRITE, NULL);
	add_entry(new_ent);

	return true;
}

int block_rules::post_parse_profile_file(Profile *prof)
{
	perm32_t cp_perms = 0;

	/* named transitions have been resolved by
	 * file_rule::post_parse_profile
	 */
	for (rule_t *rule : rule_ents) {
		if (rule->skip() || !rule->is_type(RULE_TYPE_FILE))
			continue;
		file_rule *entry = rule_cast<file_rule *>(rule);
		/* FIXME: currently change_profile also implies onexec */
		cp_perms |= entry->perms & (AA_CHANGE_PROFILE);
	}

	/* if there are change_profile rules, this implies that we need
	 * access to some /proc/ interfaces
	 */
	if (cp_perms & AA_CHANGE_PROFILE) {
		if (!prof->main_block->rules.add_proc_access(CHANGEPROFILE_PATH))
			return -1;
	}
	return 0;
}

bool block_rules::add_prefix(const prefixes &p, const char *&error)
{
	if (p.rule_mode == rule_mode_t::PROMPT)
		uses_prompt_rules = true;

	for (rule_t *r : rule_ents) {
		prefix_rule_t *rule = (prefix_rule_t *)r;
		if (!rule->add_prefix(p, error))
			return false;
	}

	net.apply_compat_prefix(p);

	if (!caps.add_prefix(p, error))
		return false;

	if (!rlimits.add_prefix(p, error))
		return false;

	return true;
}

block_rules::block_rules(const block_rules &p)
{
	std::fill(exec_table, exec_table + AA_EXEC_COUNT, (char *)NULL);

	for (int i = (AA_EXEC_LOCAL >> 10) + 1; i < AA_EXEC_COUNT; i++)
		if (p.exec_table[i])
			exec_table[i] = strdup(p.exec_table[i]);

	for (rule_t *r : p.rule_ents) {
		add_rule(r->clone());
	}

	rlimits = p.rlimits;
	caps = p.caps;
	add_compat_net(&(p.net));
	uses_prompt_rules = p.uses_prompt_rules;
}

ostream &block_rules::dump(ostream &os)
{
	// TODO add compat net dump
	// TODO add rlimit dump
	caps.dump();

	debug_file_rules(rule_ents);

	for (rule_t *rule : rule_ents) {
		if (rule->is_type(RULE_TYPE_FILE))
			continue;
		rule->dump(os);
	}

	return os;
}
