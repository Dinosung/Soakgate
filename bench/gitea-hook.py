# Logged-in Gitea: uncapped, ZAP ran out of memory (46 and 135 min); capped at 60 min it spent the hour
# on issue-search filter combinations and never tested the planted bug. Skip list filters, keep the cap.
FILTERS = r".*[?&](q|sort|state|type|page|search_mode|labels|milestone|poster|assignee|project|archived|fuzzy|language|tab|limit|style|whitespace|period)=.*"


def zap_started(zap, target):
    zap.spider.exclude_from_scan(FILTERS)
    zap.ascan.exclude_from_scan(FILTERS)
    zap.ascan.set_option_max_scan_duration_in_mins(60)
