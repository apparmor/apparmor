/*
 *   Copyright (c) 2023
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

#include "profile.h"
#include "all_rule.h"
#include "af_unix.h"
#include "dbus.h"
#include "io_uring.h"
#include "mqueue.h"
#include "network.h"
#include "ptrace.h"
#include "signal.h"
#include "userns.h"
#include "mount.h"
#include "file_rule.h"
#include "exec_rule.h"

#include <string.h>


void all_rule::add_implied_rules(Profile &prof)
{
	prefix_rule_t *rule;
	/* add_prefix() has stored the rule's own prefix: a plain deny is
	 * DENY with audit IMPLIED (quiet) and audit deny is DENY with audit
	 * UNSPECIFIED. The rules generated below take a prefix as it is
	 * written, so turn the stored form back into that
	 */
	prefixes written = *this;
	if (rule_mode == rule_mode_t::DENY)
		written.audit = audit.audit == audit_t::IMPLIED ?
				audit_t::UNSPECIFIED : audit_t::FORCE;
	const prefixes *prefix = &written;

	rule = new unix_rule(0xffffffff, AA_VALID_NET_PERMS, audit, rule_mode);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new dbus_rule(0, NULL, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new io_uring_rule(0, NULL, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new mqueue_rule(0, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new ptrace_rule(0, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new signal_rule(0, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new userns_rule(0, NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new mnt_rule(NULL, NULL, NULL, NULL, AA_MAY_MOUNT);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new mnt_rule(NULL, NULL, NULL, NULL, AA_DUMMY_REMOUNT);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new mnt_rule(NULL, NULL, NULL, NULL, AA_MAY_UMOUNT);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new mnt_rule(NULL, NULL, NULL, NULL, AA_MAY_PIVOTROOT);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);

	rule = new network_rule(0, (struct cond_entry *)NULL, (struct cond_entry *)NULL);
	(void) rule->add_prefix(*prefix);
	prof.main_block->add_rule(rule);
	prof.main_block->add_compat_net(static_cast<network_rule *>(rule));
	
	/* rules that have not been converted to use rule.h */

	//file no x
	{
		const char *error;
		file_rule *entry;
		char *path = strdup("/{**,}");
		if (!path) {
			yyerror(_("Memory allocation error."));
		}
		int perms = (AA_BASE_PERMS & ~(AA_EXEC_TYPE | AA_MAY_EXEC));
		/* duplicate to other permission set */
		perms |= perms << AA_OTHER_SHIFT;
		entry = new file_rule(path, perms, NULL);
		if (!entry->add_prefix(*prefix, error)) {
			yyerror(_("%s"), error);
		}
		prof.main_block->add_entry(entry);
	}
	// lower priority ix
	{
		const char *error;
		exec_rule *entry;
		char *path = strdup("/{**,}");
		if (!path)
			yyerror(_("Memory allocation error."));
		int perms = AA_MAY_EXEC;
		prefixes ix_prefix;

		// TODO:
		// need a better way to make sure the prefix is initialized
		// without a constructor or copy constructor
		ix_prefix.priority = prefix->priority - 1;
		ix_prefix.audit = prefix->audit;
		ix_prefix.rule_mode = prefix->rule_mode;
		ix_prefix.owner = prefix->owner;

		if (rule_mode != rule_mode_t::DENY)
			perms |= AA_EXEC_INHERIT;
		/* duplicate to other permission set */
		perms |= perms << AA_OTHER_SHIFT;
		entry = new exec_rule(path, perms, NULL);
		if (!entry->add_prefix(ix_prefix, error)) {
			yyerror(_("%s"), error);
		}
		prof.main_block->add_entry(entry);
	}
	// caps
	{
		prof.main_block->add_capabilities(*prefix, 0xffffffffffffffff);
	}
	
	// TODO: rlimit
}
