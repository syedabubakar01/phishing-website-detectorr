import tldextract

TRUSTED_BRANDS = ["google", "microsoft", "amazon", "apple", "facebook", "netflix", "paypal", "sbi", "hdfc", "github"]

def calculate_levenshtein(s1, s2):
    if len(s1) < len(s2):
        return calculate_levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]

def analyze_typosquatting(url):
    ext = tldextract.extract(url.lower())
    domain_part = ext.domain

    if not domain_part:
        return {"is_squatted": "False", "mimicked_brand": "None"}

    for brand in TRUSTED_BRANDS:
        if domain_part == brand:
            return {"is_squatted": "False", "mimicked_brand": "None"}
            
        distance = calculate_levenshtein(domain_part, brand)
        if 1 <= distance <= 2:
            return {"is_squatted": "True", "mimicked_brand": brand.upper()}

    return {"is_squatted": "False", "mimicked_brand": "None"}