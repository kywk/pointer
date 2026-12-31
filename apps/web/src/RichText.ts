import type { FunctionalComponent } from 'vue'

// Renders one translated sentence and puts a slot at each {name} in it, so a
// link or code can stand where each language needs it.
const RichText: FunctionalComponent<{ text: string }> = ({ text }, { slots }) =>
  text.split(/\{(\w+)\}/).map((part, i) => i % 2 ? slots[part]?.() ?? `{${part}}` : part)
RichText.props = ['text']
export default RichText
