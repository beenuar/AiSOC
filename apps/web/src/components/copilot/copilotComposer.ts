/** Let the IME keep Enter while choosing text, including engines that
 * clear isComposing before the last keydown but still report code 229. */
export function shouldSubmitCopilot(event: KeyboardEvent): boolean {
  return event.key === 'Enter' && !event.shiftKey && !event.isComposing && event.keyCode !== 229;
}
