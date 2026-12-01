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

#include <string>
#include <ostream>

#include "parser.h"
#include "profile.h"
#include "link_rule.h"
#include "immunix.h"
#include "libapparmor_re/apparmor_re.h"
#include "libapparmor_re/aare_rules.h"

using namespace std;

ostream &link_rule::dump(ostream &os)
{
	prefix_rule_t::dump(os);

	os << "link ";
	if (HAS_MAY_LINK(SHIFT_TO_BASE(perms, AA_USER_SHIFT)))
		os << "owner";
	os << ":";
	if (HAS_MAY_LINK(SHIFT_TO_BASE(perms, AA_OTHER_SHIFT)))
		os << "other";
	os << " ";
	if (subset)
		os << "subset ";
	os << (name ? name : "<NULL>") << " -> "
	   << (link_name ? link_name : "/**") << "\n";

	return os;
}

rule_result_t link_rule::gen_policy_re(Profile &prof)
{
	aare_rules *dfarules = prof.dfa.rules;
	std::string tbuf, lbuf;
	perm32_t lperms = perms & AA_LINK_BITS;
	const char *vec[2];
	pattern_t ptype;
	int pos;

	filter_slashes(name);
	ptype = convert_aaregex_to_pcre(name, 0, glob_default, tbuf, &pos);
	if (ptype == pattern_t::Invalid)
		return rule_result_t::ERROR;
	pattern_type = ptype;

	/* the link bit on the first entry of the pair should not get
	 * masked out by a deny rule, as both pieces of the link pair must
	 * match. audit info for the link is carried on the second entry
	 * of the pair.
	 *
	 * So the first entry is only recorded for allow rules
	 */
	if (rule_mode != rule_mode_t::DENY &&
	    !dfarules->add_rule(tbuf.c_str(), priority, rule_mode, perms,
				audit == audit_t::FORCE ? perms : 0,
				parseopts))
		return rule_result_t::ERROR;

	/* add the pair rule */
	vec[0] = tbuf.c_str();
	if (link_name) {
		filter_slashes(link_name);
		ptype = convert_aaregex_to_pcre(link_name, 0, glob_default,
						lbuf, &pos);
		if (ptype == pattern_t::Invalid)
			return rule_result_t::ERROR;
		if (subset)
			lperms |= LINK_TO_LINK_SUBSET(lperms);
		vec[1] = lbuf.c_str();
	} else {
		lperms |= LINK_TO_LINK_SUBSET(lperms);
		vec[1] = "/[^/].*";
	}
	if (!dfarules->add_rule_vec(priority, rule_mode, lperms,
				    audit == audit_t::FORCE ? lperms & AA_LINK_BITS : 0,
				    2, vec, parseopts, false))
		return rule_result_t::ERROR;

	return rule_result_t::OK;
}
