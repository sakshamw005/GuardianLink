import argparse
import json
import math
import os
import re
import zlib
from collections import Counter
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATA_PATHS = [
    os.path.join(SCRIPT_DIR, '../ml/data/StealthPhisher.csv'),
    os.path.join(SCRIPT_DIR, '../../StealthPhisher.csv'),
    r'C:\Users\264018\Downloads\StealthPhisher2025.csv',
]
MODEL_DIR = os.path.join(SCRIPT_DIR, '../ml/models/url_classifier')

LEXICAL_FEATURE_NAMES = [
    'LengthOfURL',
    'DomainLength',
    'IsDomainIP',
    'TLDLength',
    'LetterCntInURL',
    'URLLetterRatio',
    'DigitCntInURL',
    'URLDigitRatio',
    'EqualCharCnt',
    'QuesMarkCnt',
    'AmpCharCnt',
    'OtherSpclCharCnt',
    'URLOtherSpclCharRatio',
    'NumberOfSubdomains',
    'NumberOfDots',
    'HavingPath',
    'PathLength',
    'HavingQuery',
    'HavingFragment',
    'HavingAnchor',
    'ShannonEntropy',
    'FractalDimension',
    'KolmogorovComplexity',
    'HexPattern',
    'Base64Pattern',
    'LikelinessIndex',
]

# Mapping: output model feature name -> StealthPhisher2025.csv column name
CSV_CONTENT_COLUMN_MAP = {
    'HasSSL': 'HasSSL',
    'LineOfCode': 'LineOfCode',
    'LongestLineLength': 'LongestLineLength',
    'HasTitle': 'HasTitle',
    'HasFavicon': 'HasFavicon',
    'HasRobots': 'HasRobotsBlocked',
    'IsResponsive': 'IsResponsive',
    'IsURLRedirect': 'IsURLRedirects',
    'IsSelfRedirect': 'IsSelfRedirects',
    'HasDescription': 'HasDescription',
    'HasPopup': 'HasPopup',
    'HasIFrame': 'HasIFrame',
    'IsFormSubmit': 'IsFormSubmitExternal',
    'HasSocialNet': 'HasSocialMediaPage',
    'HasSubmitButton': 'HasSubmitButton',
    'HasHiddenFields': 'HasHiddenFields',
    'HasPasswordField': 'HasPasswordFields',
    'HasBanking': 'HasBankingKey',
    'HasPayment': 'HasPaymentKey',
    'HasCrypto': 'HasCryptoKey',
    'HasCopyright': 'HasCopyrightInfoKey',
    'CntImages': 'CntImages',
    'CntFilesCSS': 'CntFilesCSS',
    'CntFilesJS': 'CntFilesJS',
    'CntSelfHRef': 'CntSelfHRef',
    'CntEmptyRef': 'CntEmptyRef',
    'CntExternalRef': 'CntExternalRef',
    'CntPopup': 'CntPopup',
    'CntIFrame': 'CntIFrame',
    'IsUnreachable': 'IsUnreachable',
}

CONTENT_FEATURE_NAMES = list(CSV_CONTENT_COLUMN_MAP.keys())
HYBRID_FEATURE_NAMES = LEXICAL_FEATURE_NAMES + CONTENT_FEATURE_NAMES

RE_SCHEME = re.compile(r'^[a-zA-Z][a-zA-Z\d+\-.]*://')
RE_IPV4 = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
RE_IPV6 = re.compile(r'^[0-9a-fA-F:]+$')
RE_LETTERS = re.compile(r'[a-zA-Z]')
RE_DIGITS = re.compile(r'[0-9]')
RE_HEX = re.compile(r'(?:%[0-9a-fA-F]{2}|0x[0-9a-fA-F]+|[0-9a-fA-F]{16,})')
RE_B64 = re.compile(r'[A-Za-z0-9+/]{16,}={0,2}')


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def normalize_url_without_www(raw_url: str):
    url_str = str(raw_url).strip() if raw_url is not None else ''
    with_scheme = url_str if RE_SCHEME.match(url_str) else f'https://{url_str}'
    try:
        parsed = urlsplit(with_scheme)
        netloc = parsed.netloc
        hostname = (parsed.hostname or '').lower().strip('[]')
        if hostname.startswith('www.'):
            # Strip www. from netloc while preserving optional port
            netloc = netloc[4:] if netloc.lower().startswith('www.') else netloc
            hostname = hostname[4:]
        pathname = parsed.path if parsed.path else '/'
        rebuilt = f'{parsed.scheme}://{netloc}{pathname}'
        if parsed.query:
            rebuilt += f'?{parsed.query}'
        elif '?' in with_scheme:
            rebuilt += '?'
        if parsed.fragment:
            rebuilt += f'#{parsed.fragment}'
        elif '#' in with_scheme:
            rebuilt += '#'
        return parsed, hostname, pathname, rebuilt
    except Exception:
        return None, '', '/', url_str


def extract_lexical_features_py(raw_url: str) -> list:
    parsed, hostname, pathname, url_str = normalize_url_without_www(raw_url)
    if parsed is not None:
        search = f'?{parsed.query}' if parsed.query else ('?' if '?' in url_str else '')
        hash_part = f'#{parsed.fragment}' if parsed.fragment else ('#' if '#' in url_str else '')
    else:
        search = ''
        hash_part = ''

    is_ip = 1 if (RE_IPV4.match(hostname) or (':' in hostname and RE_IPV6.match(hostname))) else 0
    host_parts = [p for p in hostname.split('.') if p]
    tld_length = 0 if (is_ip or len(host_parts) < 2) else len(host_parts[-1])
    num_subdomains = 0 if is_ip else max(0, len(host_parts) - 2)

    length_of_url = len(url_str)
    safe_len = max(1, length_of_url)
    letter_cnt = len(RE_LETTERS.findall(url_str))
    digit_cnt = len(RE_DIGITS.findall(url_str))
    equal_cnt = url_str.count('=')
    ques_cnt = url_str.count('?')
    amp_cnt = url_str.count('&')
    other_spcl_cnt = max(0, length_of_url - letter_cnt - digit_cnt - equal_cnt - ques_cnt - amp_cnt)
    num_dots = url_str.count('.')

    unique_chars = len(set(url_str))
    fractal_dim = (math.log2(max(1, unique_chars)) / math.log2(length_of_url)) if length_of_url > 1 else 0.0
    compressed_len = len(zlib.compress(url_str.encode('utf-8'))) if url_str else 0
    kolmogorov = compressed_len / safe_len

    hex_cnt = len(RE_HEX.findall(url_str))
    b64_cnt = len(RE_B64.findall(pathname + search + hash_part))

    domain_letters = len(RE_LETTERS.findall(hostname))
    url_digit_ratio = digit_cnt / safe_len
    likeliness = (domain_letters / max(1, len(hostname))) * (1.0 - url_digit_ratio)

    return [
        length_of_url,
        len(hostname),
        is_ip,
        tld_length,
        letter_cnt,
        letter_cnt / safe_len,
        digit_cnt,
        url_digit_ratio,
        equal_cnt,
        ques_cnt,
        amp_cnt,
        other_spcl_cnt,
        other_spcl_cnt / safe_len,
        num_subdomains,
        num_dots,
        1 if (pathname and pathname != '/') else 0,
        len(pathname),
        1 if len(search) > 1 else 0,
        1 if len(hash_part) > 1 else 0,
        1 if '#' in url_str else 0,
        shannon_entropy(url_str),
        fractal_dim,
        kolmogorov,
        hex_cnt,
        b64_cnt,
        likeliness,
    ]


def serialize_decision_tree(tree_model, feature_names):
    tree = tree_model.tree_
    left = tree.children_left
    right = tree.children_right
    threshold = tree.threshold
    feature = tree.feature
    value = tree.value

    def recurse(node):
        if left[node] == -1 and right[node] == -1:
            counts = value[node][0]
            total = float(sum(counts))
            # Binary classifier: index 0 = safe/legitimate, index 1 = phishing
            probs = [round(float(c / total), 4) if total > 0 else 0.0 for c in counts]
            return {'leaf': probs}
        return {
            'split': feature_names[feature[node]],
            'threshold': round(float(threshold[node]), 5),
            'yes': recurse(left[node]),
            'no': recurse(right[node]),
        }

    return recurse(0)


def resolve_data_path(explicit_path: str) -> str:
    if explicit_path:
        if os.path.exists(explicit_path):
            return explicit_path
        raise FileNotFoundError(f'Dataset not found at {explicit_path}')
    for candidate in DEFAULT_DATA_PATHS:
        if os.path.exists(candidate):
            return candidate
    raise FileNotFoundError('StealthPhisher CSV not found. Pass --data path/to/StealthPhisher2025.csv')


def train_and_export(name, X_train, y_train, X_test, y_test, feature_names, output_path):
    print(f'\n=== Training {name} ({len(feature_names)} features, {len(X_train)} train / {len(X_test)} test) ===')
    clf = RandomForestClassifier(
        n_estimators=80,
        max_depth=14,
        min_samples_leaf=5,
        class_weight='balanced_subsample',
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]

    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    auc = roc_auc_score(y_test, y_prob)

    print(f'Precision: {prec:.4f} | Recall: {rec:.4f} | F1: {f1:.4f} | ROC-AUC: {auc:.4f}')
    print(classification_report(y_test, y_pred, target_names=['legitimate', 'phishing']))

    trees = [serialize_decision_tree(est, feature_names) for est in clf.estimators_]
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(trees, f, separators=(',', ':'))

    size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f'✓ Saved {output_path} ({size_mb:.2f} MB)')

    return {
        'precision': round(float(prec), 4),
        'recall': round(float(rec), 4),
        'f1': round(float(f1), 4),
        'roc_auc': round(float(auc), 4),
        'num_trees': len(trees),
        'num_features': len(feature_names),
        'feature_names': feature_names,
    }


def main():
    parser = argparse.ArgumentParser(description='Train dual-mode StealthPhisher models for GuardianLink')
    parser.add_argument('--data', type=str, default=None, help='Path to StealthPhisher CSV dataset')
    args = parser.parse_args()

    data_path = resolve_data_path(args.data)
    print(f'Loading {data_path}...')
    df = pd.read_csv(data_path)
    df.columns = df.columns.str.strip()
    print(f'Loaded {len(df)} rows, {len(df.columns)} columns.')

    # Binary target: 0 = Legitimate, 1 = Phishing
    y = df['Label'].astype(str).str.strip().str.lower().map(lambda s: 1 if s == 'phishing' else 0).values
    groups = df['Domain'].astype(str).str.lower().values

    print('Extracting Group A (26 lexical features) from raw URLs for exact Node.js parity...')
    X_lex = np.array([extract_lexical_features_py(u) for u in df['URL'].values], dtype=np.float32)

    # Domain-grouped split to prevent domain-level data leakage
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(gss.split(X_lex, y, groups=groups))

    # Augment legitimate training URLs with realistic enterprise/SaaS subdomain, path, and query variants
    # (Train split ONLY — test split remains 100% pure unaugmented StealthPhisher2025.csv rows)
    rng = np.random.default_rng(42)
    legit_train_mask = (y[train_idx] == 0)
    legit_train_domains = df['Domain'].values[train_idx][legit_train_mask]
    sample_size = min(25000, len(legit_train_domains))
    chosen = rng.choice(len(legit_train_domains), size=sample_size, replace=False)
    templates = [
        'https://{d}/login',
        'https://{d}/about/company',
        'https://docs.{d}/v2/getting-started?lang=en&tab=overview',
        'https://app.{d}/dashboard/overview',
        'https://careers.wd1.{d}/en-US/Careers/details/Role_4968945?startDate=a6e09e1f3296100014ae1d5e16f80099&locations=e2d3979e3af101936db42457076cbe8e',
        'https://us-east-1.portal.{d}/auth/callback?code=9f8e7d6c&state=12345',
    ]
    aug_urls = []
    for k, idx_d in enumerate(chosen):
        dom = str(legit_train_domains[idx_d]).strip().lower()
        if dom.startswith('www.'):
            dom = dom[4:]
        if dom:
            aug_urls.append(templates[k % len(templates)].format(d=dom))
    X_aug = np.array([extract_lexical_features_py(u) for u in aug_urls], dtype=np.float32)
    y_aug = np.zeros(len(X_aug), dtype=y.dtype)

    X_lex_train = np.vstack([X_lex[train_idx], X_aug])
    y_lex_train = np.concatenate([y[train_idx], y_aug])

    os.makedirs(MODEL_DIR, exist_ok=True)

    lex_metrics = train_and_export(
        'Lexical Model (Group A)',
        X_lex_train,
        y_lex_train,
        X_lex[test_idx],
        y[test_idx],
        LEXICAL_FEATURE_NAMES,
        os.path.join(MODEL_DIR, 'model_lexical.json'),
    )

    # Group B (30 HTML/DOM features) — filter to reachable rows (IsUnreachable == 0)
    b_cols = [CSV_CONTENT_COLUMN_MAP[name] for name in CONTENT_FEATURE_NAMES]
    X_content = df[b_cols].fillna(0).astype(np.float32).values
    X_hybrid = np.hstack([X_lex, X_content])

    reachable_mask = (df['IsUnreachable'].fillna(0).values == 0)
    hyb_train_idx = train_idx[reachable_mask[train_idx]]
    hyb_test_idx = test_idx[reachable_mask[test_idx]]

    hyb_metrics = train_and_export(
        'Hybrid Model (Group A + B)',
        X_hybrid[hyb_train_idx],
        y[hyb_train_idx],
        X_hybrid[hyb_test_idx],
        y[hyb_test_idx],
        HYBRID_FEATURE_NAMES,
        os.path.join(MODEL_DIR, 'model_hybrid.json'),
    )

    meta = {
        'dataset': os.path.basename(data_path),
        'total_rows': int(len(df)),
        'split_method': 'GroupShuffleSplit(Domain, test_size=0.2, random_state=42)',
        'class_labels': ['legitimate', 'phishing'],
        'lexical': lex_metrics,
        'hybrid': hyb_metrics,
    }
    meta_path = os.path.join(MODEL_DIR, 'metadata_stealthphisher.json')
    with open(meta_path, 'w', encoding='utf-8') as f:
        json.dump(meta, f, indent=2)
    print(f'✓ Saved metadata to {meta_path}')


if __name__ == '__main__':
    main()
