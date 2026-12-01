(() => {
  const endpoint = new URL(document.body.dataset.loginUrl, location.href);
  if (endpoint.origin !== location.origin || !endpoint.pathname.endsWith("/login-actions/authenticate")) return;
  endpoint.pathname = endpoint.pathname.replace(/\/login-actions\/authenticate$/, "/cn-branding/config");
  endpoint.search = "";
  endpoint.hash = "";

  function imageUrl(value) {
    if (typeof value !== "string" || value.length > 2048 || /[\s\\\x00-\x1f\x7f]/u.test(value)) return null;
    if (!/^https?:\/\//i.test(value) && !/^\/(?!\/|%2f|%5c)/i.test(value)) return null;
    try {
      const url = new URL(value, location.href);
      return /^(http|https):$/.test(url.protocol) && !url.username && !url.password ? url.href : null;
    } catch {
      return null;
    }
  }

  function changeText(id, value) {
    if (typeof value === "string" && value.trim() && value.length <= 180) {
      document.getElementById(id).textContent = value;
    }
  }

  fetch(endpoint, { credentials: "omit", redirect: "error" })
    .then(response => response.ok ? response.json() : null)
    .then(brand => {
      if (!brand) return;
      changeText("brand-name", brand.name);
      changeText("brand-subtitle", brand.subtitle);
      changeText("brand-system", brand.systemName);
      const background = imageUrl(brand.backgroundUrl);
      const logo = imageUrl(brand.logoUrl);
      if (background) loadImage(background, image => {
        image.id = "brand-background";
        image.className = "hero-art";
        document.getElementById(image.id).replaceWith(image);
        image.parentElement.classList.add("has-background");
      });
      if (logo) loadImage(logo, image => document.getElementById("brand-mark").replaceChildren(image));
    })
    .catch(() => {});

  function loadImage(url, loaded) {
    const image = new Image();
    image.alt = "";
    image.referrerPolicy = "no-referrer";
    image.onload = () => loaded(image);
    image.src = url;
  }
})();
