import re


def get_ha_risk_color(verdict, threat_score):
    """Get risk color for HA results"""
    verdict_norm = str(verdict).strip().lower() if verdict is not None else ''
    if verdict_norm in ['malicious']:
        return 'RED'
    elif verdict_norm in ['suspicious'] or (isinstance(threat_score, (int, float)) and threat_score > 50):
        return 'ORANGE'
    elif verdict_norm in ['whitelisted', 'no specific threat', 'clean', 'no verdict']:
        return 'GREEN'
    else:
        return 'YELLOW'

def get_ha_risk_level(verdict, threat_score):
    """Get risk level for HA results"""
    verdict_norm = str(verdict).strip().lower() if verdict is not None else ''
    if verdict_norm in ['malicious']:
        return 'HIGH RISK'
    elif verdict_norm in ['suspicious'] or (isinstance(threat_score, (int, float)) and threat_score > 50):
        return 'MEDIUM RISK'
    elif verdict_norm in ['whitelisted', 'no specific threat', 'clean', 'no verdict']:
        return 'CLEAN'
    else:
        return 'UNKNOWN'
