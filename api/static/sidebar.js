/* Colapso del sidebar (compartido por todas las páginas del panel).
 *
 * - toggleNav(): alterna la clase `nav-collapsed` sobre <html> y persiste el
 *   estado en localStorage. El <head> de cada página ya restaura el estado al
 *   cargar (para no parpadear); acá sólo inyectamos los botones y el toggle.
 * - Inyecta un botón "colapsar" dentro del sidebar y un botón flotante
 *   "mostrar" que sólo se ve cuando está colapsado. */
(function () {
  /* Una sesión vencida devuelve JSON 401, no una navegación. El guard es
   * global para que múltiples respuestas disparen un solo replace. */
  if (!window.__socFetchHandles401) {
    window.__socFetchHandles401 = true;
    var originalFetch = window.fetch.bind(window);
    window.fetch = function () {
      var args = arguments;
      return originalFetch.apply(null, args).then(function (response) {
        if (response.status === 401 && window.location.pathname !== "/static/login.html" && !window.__socAuthRedirecting) {
          window.__socAuthRedirecting = true;
          window.location.replace("/static/login.html");
        }
        return response;
      });
    };
  }

  var STORE_KEY = "soc.navCollapsed";
  // Mismo punto de corte que el @media de sidebar.css.
  var NARROW = "(max-width: 900px)";

  function isNarrow() {
    return window.matchMedia && window.matchMedia(NARROW).matches;
  }

  /* En pantallas angostas el menú es un panel que se desliza por encima del
     contenido, así que el botón abre y cierra (clase `nav-open`) en vez de
     alternar el colapso del escritorio. El estado NO se persiste: dejar el
     menú abierto entre páginas taparía el contenido al volver. */
  function closeNav() {
    document.documentElement.classList.remove("nav-open");
  }

  function toggleNav() {
    if (isNarrow()) {
      document.documentElement.classList.toggle("nav-open");
      return;
    }
    var collapsed = document.documentElement.classList.toggle("nav-collapsed");
    try {
      localStorage.setItem(STORE_KEY, collapsed ? "1" : "0");
    } catch (e) {
      /* localStorage no disponible: el toggle sigue funcionando en memoria. */
    }
  }
  window.toggleNav = toggleNav;

  var COLLAPSE_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="11 17 6 12 11 7"/><polyline points="18 17 13 12 18 7"/></svg>';
  var REOPEN_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>';
  var BELL_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>';
  var SUN_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>';
  var MOON_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
  var THEME_KEY = "soc.theme";

  // Íconos del menú, por página. El colapso deja solo estos íconos (riel),
  // así que cada enlace de navegación necesita uno.
  function _svg(paths) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + '</svg>';
  }
  var NAV_ICONS = {
    "/static/dashboard.html": _svg('<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>'),
    "/static/incidents.html": _svg('<path d="M10.3 3.6 1.8 18A1.5 1.5 0 0 0 3.1 20.3h17.8A1.5 1.5 0 0 0 22.2 18L13.7 3.6a1.5 1.5 0 0 0-2.6 0z"/><path d="M12 9v4M12 17h.01"/>'),
    "/static/guardrails.html": _svg('<path d="M12 3l7 3v5c0 4.4-3 7.2-7 8-4-.8-7-3.6-7-8V6z"/><path d="M9 12l2 2 4-4"/>'),
    "/static/mitre.html": _svg('<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>'),
    "/static/marketplace.html": _svg('<path d="M3 9l1-5h16l1 5"/><path d="M4 9v10a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V9"/><path d="M9 20v-6h6v6"/>'),
    "/static/auth.html": _svg('<rect x="4" y="11" width="16" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'),
    "/static/config.html": _svg('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-2.81 1.17V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 7.5 19.4l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 5.6 13.4H5.5a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 7.5 7.8l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 13 5.6V5.5a2 2 0 0 1 4 0v.09A1.65 1.65 0 0 0 19.4 7.5l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 20.4 13H21a2 2 0 0 1 0 4h-.09"/>'),
    "/static/ai.html": _svg('<path d="M12 3v3M12 18v3M4.2 7.5l2.6 1.5M17.2 15l2.6 1.5M19.8 7.5l-2.6 1.5M6.8 15l-2.6 1.5"/><circle cx="12" cy="12" r="3"/>'),
    "/static/quick-wins.html": _svg('<path d="M13 2 3 14h8l-1 8 11-13h-8z"/>'),
    "/static/casos.html": _svg('<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/>'),
    "/static/detecciones.html": _svg('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/>'),
    "/static/help.html": _svg('<circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4"/><path d="M12 17h.01"/>'),
    _default: _svg('<circle cx="12" cy="12" r="9"/>'),
  };

  function _navIcon(href) {
    if (NAV_ICONS[href]) return NAV_ICONS[href];
    var path = String(href || "").split("#")[0].split("?")[0];
    return NAV_ICONS[path] || NAV_ICONS._default;
  }

  // Convierte un enlace de texto en ícono + etiqueta (para que el colapso deje
  // solo el ícono). Idempotente.
  function enhanceNavLink(a) {
    if (!a || a.querySelector(".nav-label")) return;
    var txt = (a.textContent || "").trim();
    a.textContent = "";
    var ico = document.createElement("span");
    ico.className = "nav-ico";
    ico.setAttribute("aria-hidden", "true");
    ico.innerHTML = _navIcon(a.getAttribute("href") || "");
    var label = document.createElement("span");
    label.className = "nav-label";
    label.textContent = txt;
    a.appendChild(ico);
    a.appendChild(label);
    if (txt) a.title = txt; // tooltip cuando está colapsado
  }

  function enhanceNav(sidebar) {
    sidebar.querySelectorAll(".side-nav a").forEach(enhanceNavLink);
  }

  // "Quick wins" en el menú, con su propia página.
  function addQuickWinsNav() {
    if (document.querySelector('.side-nav a[href="/static/quick-wins.html"]')) return;
    var incidents = document.querySelector('.side-nav a[href="/static/incidents.html"]');
    var anchor = incidents || document.querySelector('.side-nav a[href="/static/dashboard.html"]');
    if (!anchor) return;
    var link = document.createElement("a");
    link.href = "/static/quick-wins.html";
    link.textContent = "Quick wins";
    if (window.location.pathname === "/static/quick-wins.html") {
      var cur = document.querySelector('.side-nav a.active');
      if (cur) { cur.classList.remove("active"); cur.removeAttribute("aria-current"); }
      link.className = "active";
      link.setAttribute("aria-current", "page");
    }
    anchor.parentNode.insertBefore(link, anchor.nextSibling);
    enhanceNavLink(link);
  }

  // "Casos" en Operación, después de Incidentes (vista correlacionada).
  function addCasesNav() {
    if (document.querySelector('.side-nav a[href="/static/casos.html"]')) return;
    var anchor = document.querySelector('.side-nav a[href="/static/incidents.html"]');
    if (!anchor || !anchor.parentNode) return;
    var link = document.createElement("a");
    link.href = "/static/casos.html";
    link.textContent = "Casos";
    if (window.location.pathname === "/static/casos.html") {
      var cur = document.querySelector('.side-nav a.active');
      if (cur) { cur.classList.remove("active"); cur.removeAttribute("aria-current"); }
      link.className = "active";
      link.setAttribute("aria-current", "page");
    }
    anchor.parentNode.insertBefore(link, anchor.nextSibling);
    enhanceNavLink(link);
  }

  // "Detecciones" en Protección, después de MITRE (catálogo de reglas).
  function addDetectionsNav() {
    if (document.querySelector('.side-nav a[href="/static/detecciones.html"]')) return;
    var anchor = document.querySelector('.side-nav a[href="/static/mitre.html"]');
    if (!anchor || !anchor.parentNode) return;
    var link = document.createElement("a");
    link.href = "/static/detecciones.html";
    link.textContent = "Detecciones";
    if (window.location.pathname === "/static/detecciones.html") {
      var cur = document.querySelector('.side-nav a.active');
      if (cur) { cur.classList.remove("active"); cur.removeAttribute("aria-current"); }
      link.className = "active";
      link.setAttribute("aria-current", "page");
    }
    anchor.parentNode.insertBefore(link, anchor.nextSibling);
    enhanceNavLink(link);
  }

  // "Ayuda" al final del menú, con su propia página (manual de uso in-app).
  function addHelpNav() {
    if (document.querySelector('.side-nav a[href="/static/help.html"]')) return;
    var nav = document.querySelector(".side-nav");
    var anchor = document.querySelector('.side-nav a[href="/static/config.html"]');
    if (!nav) return;
    var link = document.createElement("a");
    link.href = "/static/help.html";
    link.textContent = "Ayuda";
    if (window.location.pathname === "/static/help.html") {
      var cur = document.querySelector('.side-nav a.active');
      if (cur) { cur.classList.remove("active"); cur.removeAttribute("aria-current"); }
      link.className = "active";
      link.setAttribute("aria-current", "page");
    }
    // Después de "Configuración" si existe; si no, al final del menú.
    if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(link, anchor.nextSibling);
    else nav.appendChild(link);
    enhanceNavLink(link);
  }

  function isDark() {
    return document.documentElement.getAttribute("data-theme") === "dark";
  }

  function applyThemeButton(btn) {
    btn.innerHTML = isDark() ? SUN_ICON : MOON_ICON;
    var label = isDark() ? "Cambiar a tema claro" : "Cambiar a tema oscuro";
    btn.setAttribute("aria-label", label);
    btn.title = label;
  }

  function toggleTheme(btn) {
    var theme = isDark() ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (e) {
      /* Sin localStorage, el tema sigue funcionando durante esta página. */
    }
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = theme === "dark" ? "#0D0D0D" : "#EFF0F3";
    if (btn) applyThemeButton(btn);
    document.dispatchEvent(new CustomEvent("soc:themechange", { detail: { theme: theme } }));
  }
  window.toggleTheme = toggleTheme;

  function init() {
    var sidebar = document.querySelector(".sidebar");
    if (!sidebar) return;

    addCasesNav();
    addDetectionsNav();
    addQuickWinsNav();
    addHelpNav();
    enhanceNav(sidebar);
    // El menú ya está armado (íconos + enlaces inyectados): revelarlo. Hasta
    // acá estuvo oculto por CSS (.side-nav visibility:hidden) para que no se
    // vea el estado "a medio armar" en cada recarga de página. Esto corre
    // sincrónico, antes del primer pintado, así el menú aparece ya completo.
    sidebar.classList.add("nav-ready");

    if (!sidebar.querySelector(".nav-collapse-btn")) {
      var collapseBtn = document.createElement("button");
      collapseBtn.type = "button";
      collapseBtn.className = "nav-collapse-btn";
      collapseBtn.title = "Colapsar menú";
      collapseBtn.setAttribute("aria-label", "Colapsar menú");
      // Mismo patrón ícono+etiqueta que los enlaces del menú (.nav-ico/.nav-label),
      // así reusa la regla que ya oculta .nav-label en el riel colapsado, sin
      // reglas nuevas. Apendido DESPUÉS de .sidebar-spacer: en el flujo flex-col
      // del sidebar, eso ya lo deja al pie en vez de necesitar position:absolute.
      collapseBtn.innerHTML =
        '<span class="nav-ico">' + COLLAPSE_ICON + "</span>" +
        '<span class="nav-label">Colapsar menú</span>';
      collapseBtn.addEventListener("click", toggleNav);
      sidebar.appendChild(collapseBtn);
    }

    if (!document.querySelector(".nav-reopen")) {
      var reopenBtn = document.createElement("button");
      reopenBtn.type = "button";
      reopenBtn.className = "nav-reopen";
      reopenBtn.title = "Mostrar menú";
      reopenBtn.setAttribute("aria-label", "Mostrar menú");
      reopenBtn.innerHTML = REOPEN_ICON;
      reopenBtn.addEventListener("click", toggleNav);
      document.body.appendChild(reopenBtn);
    }

    // Fondo para cerrar tocando afuera (sólo se ve en pantallas angostas).
    if (!document.querySelector(".nav-backdrop")) {
      var backdrop = document.createElement("div");
      backdrop.className = "nav-backdrop";
      backdrop.setAttribute("aria-hidden", "true");
      backdrop.addEventListener("click", closeNav);
      document.body.appendChild(backdrop);
    }

    // Tocar una sección navega a otra página: el panel tiene que quedar cerrado
    // en la siguiente, no tapando lo que el analista fue a ver.
    sidebar.querySelectorAll(".side-nav a").forEach(function (a) {
      a.addEventListener("click", closeNav);
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeNav();
    });

    // Al pasar a una pantalla ancha el panel deja de tener sentido: el sidebar
    // vuelve al flujo y `nav-open` quedaría pegado sin nada que lo cierre.
    if (window.matchMedia) {
      var mq = window.matchMedia(NARROW);
      var onChange = function (e) { if (!e.matches) closeNav(); };
      if (mq.addEventListener) mq.addEventListener("change", onChange);
      else if (mq.addListener) mq.addListener(onChange);
    }
  }

  /* Topbar compartida (pendientes de aprobación + identidad). */
  function buildTopbar() {
    var main = document.querySelector(".app-main");
    if (!main || main.querySelector(".app-topbar")) return;
    var container = main.querySelector(".container");

    var bar = document.createElement("div");
    bar.className = "app-topbar";

    var actions = document.createElement("div");
    actions.className = "topbar-actions";

    var themeBtn = document.createElement("button");
    themeBtn.type = "button";
    themeBtn.className = "topbar-theme-btn";
    applyThemeButton(themeBtn);
    themeBtn.addEventListener("click", function () { toggleTheme(themeBtn); });

    var bell = document.createElement("a");
    bell.className = "topbar-bell";
    bell.href = "/static/incidents.html?pending=1";
    bell.title = "Incidentes con acciones pendientes de aprobación";
    bell.setAttribute("aria-label", "Ver incidentes con acciones pendientes de aprobación");
    bell.innerHTML = BELL_ICON + '<span class="topbar-bell-badge" id="topbarBellBadge" hidden></span>';

    var userSlot = document.createElement("div");
    userSlot.className = "topbar-user";

    actions.appendChild(themeBtn);
    actions.appendChild(bell);
    actions.appendChild(userSlot);
    bar.appendChild(actions);

    if (container) main.insertBefore(bar, container);
    else main.appendChild(bar);
  }

  /* Badge de la campana: cuenta `pending_approval` de GET /dashboard/kpis,
   * el mismo campo que ya consume la grilla de KPIs de dashboard.html. Cada
   * página la trae por su cuenta al cargar, sin mecanismo de polling
   * compartido (no hace falta: no es más que un número al entrar a la
   * página). Sin pendientes, no se muestra badge -- mostrar "0" sería un
   * aviso donde no hay nada que avisar. */
  function loadPendingBadge() {
    fetch("/dashboard/kpis", { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        var badge = document.getElementById("topbarBellBadge");
        if (!badge) return;
        var n = d && d.pending_approval;
        if (typeof n === "number" && n > 0) {
          badge.textContent = n > 99 ? "99+" : String(n);
          badge.hidden = false;
        } else {
          badge.hidden = true;
        }
      })
      .catch(function () { /* el panel funciona igual sin esto */ });
  }

  /* Perfil de la sesión.
   *
   * El servidor es el que manda: un perfil de solo lectura tiene bloqueado
   * TODO método que muta, por middleware, aunque el botón siga en pantalla.
   * Esto es para que la persona sepa en qué perfil está antes de intentar algo
   * y comerse un 403 sin contexto — no es el control de acceso.
   *
   * Marca <html class="role-readonly"> y expone window.SOC_ROLE, así cualquier
   * elemento con [data-requires-admin] desaparece por CSS. */
  var ROLES = {
    admin: {
      texto: "Administrador",
      ayuda: "Podés aprobar acciones y cambiar la configuración.",
    },
    readonly: {
      texto: "Solo lectura",
      ayuda: "Podés ver todo el panel; no ejecutar acciones ni cambiar la configuración.",
    },
  };

  function addAiNav(d) {
    var canConfigure = d && d.profile && d.profile.permissions && d.profile.permissions.can_configure === true;
    if (!canConfigure) return;
    var configLink = document.querySelector('.side-nav a[href="/static/config.html"]');
    if (!configLink || document.querySelector('.side-nav a[href="/static/ai.html"]')) return;
    var link = document.createElement("a");
    link.href = "/static/ai.html";
    link.textContent = "Análisis con IA";
    if (window.location.pathname === "/static/ai.html") {
      var current = document.querySelector('.side-nav a.active');
      if (current) {
        current.classList.remove("active");
        current.removeAttribute("aria-current");
      }
      link.className = "active";
      link.setAttribute("aria-current", "page");
    }
    configLink.parentNode.insertBefore(link, configLink.nextSibling);
    enhanceNavLink(link);
  }

  function marcarPerfil() {
    fetch("/auth/me", { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        var u = d && d.user;
        var rol = u && u.role;
        if (!rol) return;
        window.SOC_ROLE = rol;
        addAiNav(d);
        if (rol === "readonly") document.documentElement.classList.add("role-readonly");

        var slot = document.querySelector(".topbar-user");
        if (!slot || document.getElementById("userBox")) return;

        // Quién está operando. En un panel donde se aprueban acciones que se
        // ejecutan de verdad, la sesión no puede ser anónima para el que la
        // usa: el nombre de arriba es el que va a quedar en la auditoría.
        var meta = ROLES[rol] || { texto: rol, ayuda: "" };
        var nombre = (u.name || "").trim();
        var cuenta = (u.username || "").trim();
        var inicial = (nombre || cuenta || "?").trim().charAt(0).toUpperCase();

        // El trigger es un <button>, no un <div>: abre/cierra el menú, así
        // que necesita ser enfocable y anunciarse como tal.
        var caja = document.createElement("button");
        caja.type = "button";
        caja.id = "userBox";
        caja.className = "user-box";
        caja.setAttribute("aria-haspopup", "true");
        caja.setAttribute("aria-expanded", "false");

        var av = document.createElement("span");
        av.className = "user-avatar";
        av.setAttribute("aria-hidden", "true");
        av.textContent = inicial;

        var datos = document.createElement("span");
        datos.className = "user-datos";

        var n = document.createElement("span");
        n.className = "user-name";
        // En modo básico no hay nombre para mostrar, sólo el usuario. El
        // rol (visible igual en el header del menú desplegable) va acá como
        // title, no repetido en texto -- "SOC" alcanza para identificar a
        // quién está operando en la barra compacta.
        n.textContent = nombre || cuenta;
        n.title = cuenta + " · " + meta.texto;

        datos.appendChild(n);
        caja.appendChild(av);
        caja.appendChild(datos);

        // Excepción: solo lectura SÍ se marca de forma visible en la barra
        // compacta, no sólo en el menú -- la persona necesita saberlo ANTES
        // de intentar aprobar algo y comerse un 403 sin contexto. Admin es
        // el caso por defecto, no necesita destacarse con una etiqueta propia.
        if (rol !== "admin") {
          var b = document.createElement("span");
          b.id = "rolBadge";
          b.className = "rol-badge rol-" + rol;
          b.textContent = meta.texto;
          b.title = meta.ayuda;
          datos.appendChild(b);
        }

        var menu = buildUserMenu(nombre || cuenta, cuenta, meta.texto);
        caja.addEventListener("click", function (e) {
          e.stopPropagation();
          var abierto = menu.classList.toggle("open");
          caja.setAttribute("aria-expanded", abierto ? "true" : "false");
        });
        document.addEventListener("click", function () {
          menu.classList.remove("open");
          caja.setAttribute("aria-expanded", "false");
        });
        document.addEventListener("keydown", function (e) {
          if (e.key === "Escape") {
            menu.classList.remove("open");
            caja.setAttribute("aria-expanded", "false");
          }
        });

        var wrap = document.createElement("div");
        wrap.className = "user-menu-wrap";
        wrap.appendChild(caja);
        wrap.appendChild(menu);
        // Va en la topbar (ver buildTopbar()), no en el sidebar: así no se
        // duplica la identidad en dos lugares de la pantalla.
        slot.appendChild(wrap);

        // El click-afuera y Escape ya cierran el menú; Tab saliendo de él NO
        // disparaba ninguno de los dos, así que navegando con teclado el
        // menú se quedaba abierto y flotando sobre el resto de la página
        // mientras el foco seguía de largo. focusout con relatedTarget es la
        // única señal confiable de "el foco se fue de este contenedor" --
        // si relatedTarget está adentro de wrap (pasar de un ítem a otro, o
        // cerrar clickeando el propio trigger) no hace nada.
        wrap.addEventListener("focusout", function (e) {
          if (wrap.contains(e.relatedTarget)) return;
          menu.classList.remove("open");
          caja.setAttribute("aria-expanded", "false");
        });
      })
      .catch(function () { /* el panel funciona igual sin esto */ });
  }

  var MENU_ICONS = {
    perfil: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/></svg>',
    idioma: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
    salir: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
  };

  /* Menú del usuario. Cada ítem es real o está explícitamente marcado como lo
     que es -- nada que parezca funcionar y no haga nada:
     - "Mi perfil": enlace a profile.html, una vista de sólo lectura (no hay
       edición de cuenta en modo básico -- un único operador compartido).
       Antes decía "Editar perfil", pero no hay nada que editar ahí.
     - "Configuración de la cuenta" NO se incluye: era un enlace duplicado a
       config.html, que ya está en la navegación principal de toda página.
     - "Idioma": informativo, no un selector -- el panel sólo existe en
       español hoy; fingir que cambia algo sería peor que no tenerlo.
     - "Soporte" NO se incluye: no hay canal de soporte real todavía.
     - "Cerrar sesión": pega contra /auth/logout (Fase 1, ya portado). */
  function buildUserMenu(nombre, cuenta, rolTexto) {
    // En modo básico nombre === cuenta (no hay nombre real, ver
    // marcarPerfil()): repetir "soc" arriba y "soc · Administrador" abajo
    // es ruido, no información nueva. El subtítulo sólo suma el usuario
    // cuando es distinto del nombre que ya se está mostrando -- en modo
    // oidc (nombre real, ej. "Juan Pérez") sigue mostrando "usuario · rol".
    var sub = (cuenta && cuenta !== nombre)
      ? escapeHtml(cuenta) + ' · ' + escapeHtml(rolTexto)
      : escapeHtml(rolTexto);
    var menu = document.createElement("div");
    menu.className = "user-menu";
    menu.setAttribute("role", "menu");
    menu.innerHTML =
      '<div class="user-menu-head">' +
        '<div class="user-menu-name">' + escapeHtml(nombre) + '</div>' +
        '<div class="user-menu-sub">' + sub + '</div>' +
      '</div>' +
      '<a class="user-menu-item" href="/static/profile.html" role="menuitem">' + MENU_ICONS.perfil + '<span>Mi perfil</span></a>' +
      '<div class="user-menu-item user-menu-static" role="menuitem" aria-disabled="true" title="El panel sólo está disponible en español por ahora.">' +
        MENU_ICONS.idioma + '<span>Idioma</span><span class="user-menu-value">Español</span>' +
      '</div>' +
      '<a class="user-menu-item user-menu-danger" href="/auth/logout" role="menuitem">' + MENU_ICONS.salir + '<span>Cerrar sesión</span></a>';
    return menu;
  }

  // Global: every page's own inline <script> calls this directly (it used
  // to carry its own identical copy -- 6 of 7 were a byte-for-byte dupe of
  // this one, the 7th a strictly-worse variant that didn't guard null/undefined).
  function escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  window.escapeHtml = escapeHtml;

  // Shared label maps + tag renderers -- were copy-pasted identically across
  // dashboard.html/incidents.html (both) and guardrails.html (PRIORITY_LABEL
  // only); moved here so there's one definition instead of three.
  var PRIORITY_LABEL = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };
  var STATUS_LABEL = {
    open: "Abierto", in_progress: "En progreso", contained: "Contenido",
    resolved: "Resuelto", closed: "Cerrado",
  };

  function prioTag(priority) {
    var cls = (priority === "critical" || priority === "high") ? priority : "";
    return '<span class="prio-tag ' + cls + '">' + escapeHtml(PRIORITY_LABEL[priority] || priority || "—") + "</span>";
  }

  function statusTag(status) {
    // Emit the status itself as a class so every state gets its own colour
    // (see .status-tag.* in incidents.html / dashboard.html) -- not just
    // resolved/contained/closed. Values are the IncidentStatus enum, safe as
    // class names (open, in_progress, contained, resolved, closed).
    var cls = status ? String(status) : "";
    return '<span class="status-tag ' + cls + '">' + escapeHtml(STATUS_LABEL[status] || status || "—") + "</span>";
  }

  function relativeTime(iso) {
    if (!iso) return "—";
    var then = new Date(iso).getTime();
    if (Number.isNaN(then)) return "—";
    var diffMs = Date.now() - then;
    var mins = Math.floor(diffMs / 60000);
    if (mins < 1) return "ahora";
    if (mins < 60) return "hace " + mins + " min";
    var hours = Math.floor(mins / 60);
    if (hours < 24) return "hace " + hours + " h";
    var days = Math.floor(hours / 24);
    return "hace " + days + " d";
  }

  window.PRIORITY_LABEL = PRIORITY_LABEL;
  window.STATUS_LABEL = STATUS_LABEL;
  window.prioTag = prioTag;
  window.statusTag = statusTag;
  window.relativeTime = relativeTime;

  // Marca del cliente (api/branding.py): al lado de "SOC L1", dentro de la
  // misma fila del brand-block, en vez de reemplazarlo. Sin configurar, no
  // se inventa ni un logo ni un nombre -- el sidebar queda igual que hoy.
  function loadClientBrand() {
    var brandBlock = document.querySelector(".brand-block");
    if (!brandBlock) return;
    fetch("/auth/branding", { cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (b) {
        if (!b || (!b.org_name && !b.logo_url)) return;
        var box = document.createElement("span");
        box.className = "sidebar-client-brand";
        if (b.logo_url) {
          var img = document.createElement("img");
          img.src = b.logo_url;
          img.alt = b.org_name || "Logo del cliente";
          if (b.org_name) img.title = b.org_name;
          box.appendChild(img);
        } else if (b.org_name) {
          box.textContent = b.org_name;
        }
        brandBlock.appendChild(box);
      })
      .catch(function () {});
  }

  function initAll() {
    init();
    buildTopbar();
    loadPendingBadge();
    marcarPerfil();
    loadClientBrand();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initAll);
  } else {
    initAll();
  }
})();
