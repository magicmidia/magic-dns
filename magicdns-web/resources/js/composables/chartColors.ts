/**
 * ECharts draws on canvas and cannot read CSS variables (or oklch): resolve a theme token to rgba.
 */
export const readColor = (variable: string, alpha = 1): string => {
    const value = getComputedStyle(document.documentElement).getPropertyValue(variable).trim();
    const ctx = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    if (!ctx) return value;
    ctx.fillStyle = value;
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
};
