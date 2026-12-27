# Caps the active scan so a large app finishes with a report instead of running out of memory.
def zap_started(zap, target):
    zap.ascan.set_option_max_scan_duration_in_mins(60)
