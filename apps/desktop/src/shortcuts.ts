/** The keyboard shortcuts, grouped as the menus group them. Keep in step with components/MenuBar.tsx. */

export interface Shortcut {
  keys: string;
  what: string;
}
export interface ShortcutGroup {
  title: string;
  items: Shortcut[];
}

export const SHORTCUTS: ShortcutGroup[] = [
  {
    title: "General",
    items: [
      { keys: "Ctrl+O", what: "Open a file" },
      { keys: "Ctrl+K", what: "Command palette: go to anything" },
      { keys: "Ctrl+B", what: "Show or hide the sidebar" },
      { keys: "Ctrl+J", what: "Show or hide the inspector" },
      { keys: "Ctrl+`", what: "Show or hide the console" },
      { keys: "Esc", what: "Close a dialog, or go back" },
    ],
  },
  {
    title: "Views",
    items: [
      { keys: "1", what: "Overview" },
      { keys: "2", what: "Disassembly" },
      { keys: "Space", what: "Graph ↔ listing" },
      { keys: "Tab", what: "Pseudocode" },
    ],
  },
  {
    title: "Navigate",
    items: [
      { keys: "Alt+←", what: "Back" },
      { keys: "Alt+→", what: "Forward" },
      { keys: "X", what: "Cross references to the selected item" },
    ],
  },
  {
    title: "Edit",
    items: [
      { keys: "N", what: "Rename" },
      { keys: ";", what: "Comment" },
      { keys: "C", what: "Convert to code" },
      { keys: "D", what: "Convert to data (cycles the size)" },
      { keys: "A", what: "Convert to string" },
      { keys: "U", what: "Undefine" },
      { keys: "P", what: "Create a function" },
      { keys: "Y", what: "Function prototype" },
      { keys: "Alt+Q", what: "Apply a struct" },
      { keys: "Ctrl+Z", what: "Undo" },
      { keys: "Ctrl+Y", what: "Redo" },
    ],
  },
  {
    title: "Search",
    items: [
      { keys: "Alt+B", what: "Search a byte pattern" },
      { keys: "Alt+T", what: "Search text" },
      { keys: "Alt+I", what: "Search an immediate value" },
      { keys: "Ctrl+M", what: "Function memory" },
    ],
  },
  {
    title: "Debugger",
    items: [
      { keys: "F9", what: "Start" },
      { keys: "Shift+F5", what: "Stop" },
      { keys: "F7", what: "Step into" },
      { keys: "F8", what: "Step over" },
      { keys: "F4", what: "Run to cursor" },
      { keys: "F2", what: "Toggle a breakpoint" },
    ],
  },
];
