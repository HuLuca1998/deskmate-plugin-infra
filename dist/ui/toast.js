import { ICONS } from "./icons.js";
import { toastPolicy } from "./logic.js";
export function showToast(root, text, level = "info") {
    const policy = toastPolicy(level);
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    el.setAttribute("role", policy.role);
    const words = document.createElement("span");
    words.textContent = text;
    el.appendChild(words);
    const leave = ()=>{
        el.style.transition = "opacity 140ms ease-in, transform 140ms ease-in";
        el.style.opacity = "0";
        el.style.transform = "translateY(6px)";
        setTimeout(()=>el.remove(), 160);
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
