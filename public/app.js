
const $ = (id) => document.getElementById(id);

let loginMode = false;
let currentUser = null;

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "خطایی رخ داد");
  return data;
}

function showAuth() {
  $("auth").scrollIntoView({ behavior: "smooth" });
}

$("loginOpen").onclick = showAuth;
$("startBtn").onclick = showAuth;

$("switchAuth").onclick = () => {
  loginMode = !loginMode;
  $("authTitle").textContent = loginMode ? "ورود به حساب" : "ساخت حساب کاربری";
  $("switchAuth").textContent = loginMode
    ? "حساب ندارید؟ ثبت‌نام"
    : "قبلاً ثبت‌نام کرده‌ام؟ ورود";
  $("referral").hidden = loginMode;
};

const params = new URLSearchParams(location.search);
if (params.get("ref")) $("referral").value = params.get("ref");

$("authForm").onsubmit = async (event) => {
  event.preventDefault();
  const message = $("authMessage");
  const form = new FormData(event.target);

  try {
    const result = await api(loginMode ? "/api/login" : "/api/register", {
      method: "POST",
      body: JSON.stringify({
        username: form.get("username"),
        password: form.get("password"),
        referral: form.get("referral")
      })
    });

    message.textContent = result.message || "عملیات موفق بود";
    await loadDashboard();
  } catch (error) {
    message.textContent = error.message;
  }
};

async function loadDashboard() {
  try {
    const data = await api("/api/me");
    currentUser = data.user;

    $("dashboard").hidden = false;
    $("auth").hidden = true;
    $("welcome").textContent = `خوش آمدید، ${currentUser.username}`;

    const link = `${location.origin}/?ref=${encodeURIComponent(currentUser.referralCode)}`;
    $("inviteCode").textContent = link;

    const count = currentUser.approvedInvites;
    $("progressText").textContent = `${count} از ۳`;
    $("progressBar").style.width = `${Math.min(count / 3, 1) * 100}%`;

    $("statusText").textContent = count >= 3
      ? "شرایط دعوت تکمیل شده است؛ درخواست شما در انتظار بررسی نهایی است."
      : `برای تکمیل شرایط ${3 - count} دعوت تأییدشده دیگر نیاز دارید.`;

  } catch {
    $("dashboard").hidden = true;
    $("auth").hidden = false;
  }
}

$("copyInvite").onclick = async () => {
  await navigator.clipboard.writeText($("inviteCode").textContent);
  $("copyInvite").textContent = "کپی شد!";
  setTimeout(() => $("copyInvite").textContent = "کپی لینک", 1800);
};

$("logoutBtn").onclick = async () => {
  await api("/api/logout", { method: "POST" });
  location.reload();
};

loadDashboard();
