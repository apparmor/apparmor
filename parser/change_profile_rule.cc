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
#include <string>
#include <ostream>

#include "lib.h"
#include "parser.h"
#include "profile.h"
#include "change_profile_rule.h"
#include "immunix.h"
#include "libapparmor_re/apparmor_re.h"
#include "libapparmor_re/aare_rules.h"

using namespace std;

static int warn_change_profile = 1;

ostream &change_profile_rule::dump(ostream &os)
{
	prefix_rule_t::dump(os);

	os << "change_profile ";
	if (HAS_EXEC_UNSAFE(perms))
		os << "unsafe ";
	if (onexec)
		os << onexec << " ";
	os << "-> " << (name ? name : "<NULL>") << "\n";

	return os;
}

rule_result_t change_profile_rule::gen_policy_re(Profile &prof)
{
	aare_rules *dfarules = prof.dfa.rules;
	const char *vec[3];
	std::string tbuf, xbuf;
	autofree char *ns = NULL;
	autofree char *pname = NULL;
	int index = 1;
	uint32_t onexec_perms = AA_ONEXEC;
	pattern_t ptype;
	int pos;

	/* the name is a profile name, not a path, so slashes are not
	 * filtered
	 */
	ptype = convert_aaregex_to_pcre(name, 0, glob_default, tbuf, &pos);
	if (ptype == pattern_t::Invalid)
		return rule_result_t::ERROR;
	pattern_type = ptype;

	if ((parseopts.warn & WARN_RULE_DOWNGRADED) && audit == audit_t::FORCE && warn_change_profile) {
		/* don't have profile name here, so until this code
		 * gets refactored just throw out a generic warning
		 */
		fprintf(stderr, "Warning kernel does not support audit modifier for change_profile rule.\n");
		warn_change_profile = 0;
	}

	if (onexec) {
		ptype = convert_aaregex_to_pcre(onexec, 0, glob_default, xbuf, &pos);
		if (ptype == pattern_t::Invalid)
			return rule_result_t::ERROR;
		vec[0] = xbuf.c_str();
	} else
		/* allow change_profile for all execs */
		vec[0] = "/[^/\\x00][^\\x00]*";

	if (!features_supports_stacking) {
		bool stack;

		if (!parse_label(&stack, &ns, &pname, tbuf.c_str(), false))
			return rule_result_t::ERROR;

		if (stack) {
			fprintf(stderr,
				_("The current kernel does not support stacking of named transitions: %s\n"),
				tbuf.c_str());
			return rule_result_t::ERROR;
		}

		if (ns)
			vec[index++] = ns;
		vec[index++] = pname;
	} else {
		vec[index++] = tbuf.c_str();
	}

	/* regular change_profile rule */
	if (!dfarules->add_rule_vec(priority, rule_mode,
				    AA_CHANGE_PROFILE | onexec_perms,
				    0, index - 1, &vec[1], parseopts, false))
		return rule_result_t::ERROR;

	/* onexec rules - both rules are needed for onexec */
	if (!dfarules->add_rule_vec(priority, rule_mode, onexec_perms,
				    0, 1, vec, parseopts, false))
		return rule_result_t::ERROR;

	/**
	 * pick up any exec bits, from the frontend parser, related to
	 * unsafe exec transitions
	 */
	onexec_perms |= (perms & (AA_EXEC_BITS | ALL_AA_EXEC_UNSAFE));
	if (!dfarules->add_rule_vec(priority, rule_mode, onexec_perms, 0,
				    index, vec, parseopts, false))
		return rule_result_t::ERROR;

	return rule_result_t::OK;
}
