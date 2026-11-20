/**
 * Subsequence fuzzy match (Command Palette): every query character must appear in order. Higher score = better;
 * null = no match. Bonuses: contiguous runs, word starts, a prefix match; shorter texts win ties.
 */
export function fuzzyScore(query: string, text: string): number | null {
    const q = query.trim().toLowerCase();
    if (!q) return 0;
    const t = text.toLowerCase();

    let score = 0;
    let last = -1;
    for (const char of q) {
        if (char === ' ') continue;
        const index = t.indexOf(char, last + 1);
        if (index === -1) return null;
        score += 1;
        if (index === last + 1) score += 3;
        if (index === 0 || /[\s.\-_/&]/.test(t[index - 1])) score += 2;
        last = index;
    }

    if (t.startsWith(q)) score += 5;
    return score - t.length * 0.01;
}
