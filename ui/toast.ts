/**
 * 页面角上的提示。出错的留着不走、带一个关闭：句子长（「x、y 经过这台服务器，先改掉它们」），
 * 3 秒读不完，过后也没有别处可查。别的 3.2 秒后自己收起。
 */
import { ICONS } from "./icons.ts";
import { toastPolicy } from "./logic.ts";

export type ToastLevel = "ok" | "warn" | "danger" | "info";

export function showToast(root: HTMLElement, text: string, level: ToastLevel = "info") {
  const policy = toastPolicy(level);
  const el = document.createElement("div");
  el.className = `toast ${level}`;
  el.setAttribute("role", policy.role);
  const words = document.createElement("span");
  words.textContent = text;
  el.appendChild(words);
  const leave = () => {
    el.style.transition = "opacity 140ms ease-in, transform 140ms ease-in";
    el.style.opacity = "0";
    el.style.transform = "translateY(6px)";
    setTimeout(() => el.remove(), 160);
  };
  if (policy.sticky) {
    const close = document.createElement("button");
    close.type = "button";
    close.className = "icon-btn xs toast-close";
    close.title = "关闭";
    close.setAttribute("aria-label", "关闭这条提示");
    close.innerHTML = ICONS.close;
    close.addEventListener("click", leave);
    el.appendChild(close);
  } else setTimeout(leave, 3200);
  root.appendChild(el);
}
