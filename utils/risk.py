HIGH_RISK_MIN = 70
MEDIUM_RISK_MIN = 41


def risk_level_for_score(score):
    if score >= HIGH_RISK_MIN:
        return 'High'
    if score >= MEDIUM_RISK_MIN:
        return 'Medium'
    return 'Low'


def risk_band_for_score(score):
    return {
        'High': '70-100',
        'Medium': '41-69',
        'Low': '0-40',
    }[risk_level_for_score(score)]
