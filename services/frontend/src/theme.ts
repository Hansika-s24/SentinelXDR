import { createTheme, type MantineColorsTuple } from '@mantine/core';

// A restrained security-console palette: deep indigo primary, used sparingly,
// with severity conveyed by dedicated colors rather than the brand hue.
const indigo: MantineColorsTuple = [
  '#eef0ff', '#daddf7', '#b3b7e3', '#8a90d0', '#676ec0',
  '#5158b7', '#454db4', '#363e9f', '#2f378f', '#262e7e',
];

export const theme = createTheme({
  primaryColor: 'indigo',
  colors: { indigo },
  defaultRadius: 'md',
  fontFamily:
    'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
  headings: { fontWeight: '650' },
});

// Severity -> Mantine color, shared by badges and charts for consistency.
export const severityColor: Record<string, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'yellow',
  low: 'teal',
  informational: 'gray',
};
