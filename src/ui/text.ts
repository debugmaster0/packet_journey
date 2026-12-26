export const esc = (s: unknown): string =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** Escape text, and render `backticks` as inline code. */
export const rich = (s: string): string => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
