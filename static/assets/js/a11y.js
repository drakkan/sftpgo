/* SFTPGo Web Accessibility Runtime
 * Strictly follows native-first HTML & zero-bad-ARIA rules:
 * - No role="tablist"/role="menu" traps, no aria-live on tables/lists
 * - Single polite status announcer for short feedback
 * - Complete keyboard support for modals, KTMenu dropdowns, accordions, Dropzones, password toggles
 */
(function () {
    "use strict";

    function t(key, fallback) {
        try {
            if (window.$ && typeof $.t === "function" && window.i18next && i18next.isInitialized) {
                var val = $.t(key);
                if (val && val !== key) {
                    return val;
                }
            }
        } catch (_) {}
        return fallback || key;
    }

    // 1. Single lightweight global polite status announcer
    window.sftpgoAnnounce = function (message) {
        var region = document.getElementById("sftpgo_a11y_status");
        if (!region || !message) {
            return;
        }
        region.textContent = "";
        window.setTimeout(function () {
            region.textContent = String(message);
        }, 30);
    };

    function isFocusable(el) {
        if (!el || el.disabled || el.getAttribute("aria-hidden") === "true") {
            return false;
        }
        if (el.offsetParent === null && getComputedStyle(el).position !== "fixed") {
            return false;
        }
        return true;
    }

    function getFocusableElements(container) {
        if (!container) {
            return [];
        }
        var selector = [
            'a[href]:not([tabindex="-1"])',
            'button:not([disabled]):not([tabindex="-1"])',
            'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
            'select:not([disabled]):not([tabindex="-1"])',
            'textarea:not([disabled]):not([tabindex="-1"])',
            '[tabindex]:not([tabindex="-1"])'
        ].join(",");
        return Array.prototype.slice.call(container.querySelectorAll(selector)).filter(isFocusable);
    }

    // 2. Silence decorative icons and avoid redundant label+placeholder announcements
    function sweepSemantics(root) {
        var scope = root || document;

        // Silence KeenThemes icons, bullets, and inline spinners
        scope.querySelectorAll('i[class*="ki-"], .bullet, .spinner-border, .menu-arrow').forEach(function (el) {
            if (!el.hasAttribute("aria-label") && !el.hasAttribute("aria-labelledby")) {
                el.setAttribute("aria-hidden", "true");
            }
        });

        // Deduplicate placeholder when identical to explicit label text (prevents double reading)
        scope.querySelectorAll("input[placeholder], textarea[placeholder]").forEach(function (input) {
            var ph = (input.getAttribute("placeholder") || "").trim();
            if (!ph) {
                return;
            }
            var labelText = "";
            if (input.id) {
                var lbl = document.querySelector('label[for="' + CSS.escape(input.id) + '"]');
                if (lbl) {
                    labelText = (lbl.textContent || "").trim();
                }
            }
            if (!labelText) {
                var ariaLbl = (input.getAttribute("aria-label") || "").trim();
                if (ariaLbl) {
                    labelText = ariaLbl;
                }
            }
            if (labelText && labelText.toLowerCase() === ph.toLowerCase()) {
                input.removeAttribute("placeholder");
            }
        });

        // Ensure every unlabeled input/select/textarea inside a .form-group.row inherits its row label
        scope.querySelectorAll(".form-group.row, .fv-row").forEach(function (row) {
            var lbl = row.querySelector("label.col-form-label, label.form-label");
            if (!lbl) {
                return;
            }
            var controls = row.querySelectorAll('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]), select, textarea');
            if (controls.length === 1) {
                var ctrl = controls[0];
                if (!ctrl.hasAttribute("aria-label") && !ctrl.hasAttribute("aria-labelledby")) {
                    if (!ctrl.id) {
                        ctrl.id = "a11y_ctrl_" + Math.random().toString(36).slice(2, 9);
                    }
                    if (!lbl.getAttribute("for")) {
                        lbl.setAttribute("for", ctrl.id);
                    }
                }
            }
        });

        // Ensure remaining inputs with placeholder but no label get aria-label before deduping
        scope.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), textarea, select').forEach(function (ctrl) {
            if (ctrl.hasAttribute("aria-label") || ctrl.hasAttribute("aria-labelledby")) {
                return;
            }
            if (ctrl.id && document.querySelector('label[for="' + CSS.escape(ctrl.id) + '"]')) {
                return;
            }
            if (ctrl.closest("label")) {
                return;
            }
            var ph = (ctrl.getAttribute("placeholder") || "").trim();
            if (ph) {
                ctrl.setAttribute("aria-label", ph);
                ctrl.removeAttribute("placeholder");
            } else if (ctrl.type === "checkbox") {
                var tr = ctrl.closest("tr");
                if (tr) {
                    var link = tr.querySelector("td a");
                    var rowName = link ? (link.textContent || "").trim() : "";
                    if (rowName) {
                        ctrl.setAttribute("aria-label", t("a11y.select_item", "Select") + " " + rowName);
                    } else if (ctrl.closest("thead")) {
                        ctrl.setAttribute("aria-label", t("a11y.select_all", "Select all"));
                    } else {
                        ctrl.setAttribute("aria-label", t("a11y.select_row", "Select item"));
                    }
                }
            }
        });

        // Ensure every icon-only button or anchor gets a fallback accessible name
        scope.querySelectorAll("button, a.btn").forEach(function (btn) {
            var text = (btn.textContent || "").trim();
            if (text || btn.hasAttribute("aria-label") || btn.hasAttribute("aria-labelledby")) {
                return;
            }
            if (btn.hasAttribute("data-bs-dismiss")) {
                btn.setAttribute("aria-label", t("general.close", "Close"));
            } else if (btn.hasAttribute("data-kt-menu-trigger")) {
                var tr = btn.closest("tr");
                var nameEl = tr ? tr.querySelector("td a, td:first-child") : null;
                var rowName = nameEl ? (nameEl.textContent || "").trim() : "";
                var baseLbl = t("a11y.more_actions", "More actions");
                btn.setAttribute("aria-label", rowName ? baseLbl + ": " + rowName : baseLbl);
            } else if (btn.querySelector(".ki-cross")) {
                btn.setAttribute("aria-label", t("general.close", "Close"));
            } else if (btn.querySelector(".ki-check")) {
                btn.setAttribute("aria-label", t("general.confirm", "Confirm"));
            } else if (btn.querySelector(".ki-magnifier")) {
                btn.setAttribute("aria-label", t("general.search", "Search"));
            } else if (btn.querySelector(".ki-eye")) {
                var tr2 = btn.closest("tr");
                var nameEl2 = tr2 ? tr2.querySelector("td a") : null;
                var rowName2 = nameEl2 ? (nameEl2.textContent || "").trim() : "";
                var previewLbl = t("a11y.preview_item", "Preview");
                btn.setAttribute("aria-label", rowName2 ? previewLbl + ": " + rowName2 : previewLbl);
            } else if (btn.querySelector(".ki-fasten")) {
                btn.setAttribute("aria-label", t("share.access_links_title", "Share links"));
            }
        });

        // Ensure empty table headers have visually hidden labels
        scope.querySelectorAll("table thead th").forEach(function (th, idx) {
            var txt = (th.textContent || "").trim();
            if (!txt) {
                var span = document.createElement("span");
                span.className = "visually-hidden";
                if (th.querySelector('input[type="checkbox"]')) {
                    span.textContent = t("a11y.col_select", "Select");
                } else if (idx === th.parentElement.children.length - 1) {
                    span.textContent = t("general.actions", "Actions");
                } else {
                    span.textContent = t("a11y.col_type", "Type");
                }
                th.appendChild(span);
            }
        });

        // Enhance modals with dialog role & aria-labelledby
        scope.querySelectorAll(".modal").forEach(function (modal) {
            modal.setAttribute("role", "dialog");
            modal.setAttribute("aria-modal", "true");
            if (!modal.hasAttribute("aria-labelledby")) {
                var title = modal.querySelector(".modal-title, #modal_alert_text");
                if (title) {
                    if (!title.id) {
                        title.id = (modal.id || "modal") + "_title";
                    }
                    modal.setAttribute("aria-labelledby", title.id);
                }
            }
        });

        // Sync password visibility button attributes
        scope.querySelectorAll('[data-password-control="visibility"]').forEach(function (btn) {
            var container = btn.closest('[data-password-control="container"]');
            var input = container ? container.querySelector('[data-password-control="input"]') : null;
            var shown = input && input.getAttribute("type") === "text";
            btn.setAttribute("aria-pressed", shown ? "true" : "false");
            btn.setAttribute("aria-label", shown ? t("a11y.hide_password", "Hide password") : t("a11y.show_password", "Show password"));
        });

        // Mark KTMenu dropdown triggers with aria-expanded
        scope.querySelectorAll('[data-kt-menu-trigger]').forEach(function (trigger) {
            if (!trigger.hasAttribute("aria-expanded")) {
                var isShown = trigger.classList.contains("show") || (trigger.closest(".menu-accordion") && trigger.closest(".menu-accordion").classList.contains("show"));
                trigger.setAttribute("aria-expanded", isShown ? "true" : "false");
            }
        });

        // Ensure action anchors with href="#" get button semantics when not real navigation
        scope.querySelectorAll('a[href="#"]').forEach(function (a) {
            if (!a.hasAttribute("role")) {
                a.setAttribute("role", "button");
            }
        });
    }

    // 3. Modal focus trap + focus restore + Esc handling
    function initModalA11y() {
        var openerStack = [];

        document.addEventListener("show.bs.modal", function (ev) {
            var modal = ev.target;
            openerStack.push({ modal: modal, opener: document.activeElement });
            sweepSemantics(modal);
        });

        document.addEventListener("shown.bs.modal", function (ev) {
            var modal = ev.target;
            var focusTarget =
                modal.querySelector("[autofocus]") ||
                modal.querySelector('input:not([type="hidden"]):not([disabled]):not(.d-none), textarea:not([disabled]), select:not([disabled])') ||
                modal.querySelector("#modal_alert_ok:not(.d-none), .btn-primary:not(.d-none), .btn-clipboard-copy:not(.d-none)") ||
                getFocusableElements(modal)[0];
            if (focusTarget && typeof focusTarget.focus === "function") {
                focusTarget.focus();
            }
        });

        document.addEventListener("hidden.bs.modal", function (ev) {
            var modal = ev.target;
            for (var i = openerStack.length - 1; i >= 0; i--) {
                if (openerStack[i].modal === modal) {
                    var opener = openerStack[i].opener;
                    openerStack.splice(i, 1);
                    if (opener && document.body.contains(opener) && typeof opener.focus === "function") {
                        window.setTimeout(function () {
                            opener.focus();
                        }, 10);
                    }
                    break;
                }
            }
        });

        document.addEventListener("keydown", function (ev) {
            var openModal = document.querySelector(".modal.show");
            if (!openModal) {
                return;
            }
            if (ev.key === "Escape") {
                // Ensure Esc always closes modals cleanly (even if data-bs-keyboard was false)
                if (window.bootstrap && bootstrap.Modal) {
                    var inst = bootstrap.Modal.getInstance(openModal);
                    if (inst) {
                        ev.preventDefault();
                        inst.hide();
                    }
                }
                return;
            }
            if (ev.key === "Tab") {
                var focusables = getFocusableElements(openModal);
                if (focusables.length === 0) {
                    return;
                }
                var first = focusables[0];
                var last = focusables[focusables.length - 1];
                if (ev.shiftKey) {
                    if (document.activeElement === first || !openModal.contains(document.activeElement)) {
                        ev.preventDefault();
                        last.focus();
                    }
                } else {
                    if (document.activeElement === last || !openModal.contains(document.activeElement)) {
                        ev.preventDefault();
                        first.focus();
                    }
                }
            }
        });
    }

    // 4. Keyboard support for KTMenu dropdowns, accordions, action anchors, and mobile sidebar
    function initKeyboardMenus() {
        function syncExpandedStates() {
            document.querySelectorAll("[data-kt-menu-trigger]").forEach(function (trigger) {
                var accordion = trigger.closest(".menu-accordion");
                if (accordion && trigger === accordion) {
                    var btn = accordion.querySelector(":scope > button.menu-link, :scope > .menu-link");
                    if (btn) {
                        btn.setAttribute("aria-expanded", accordion.classList.contains("show") ? "true" : "false");
                    }
                    return;
                }
                var expanded = trigger.classList.contains("show");
                if (!expanded) {
                    var next = trigger.nextElementSibling;
                    if (next && next.classList.contains("menu-sub-dropdown") && next.classList.contains("show")) {
                        expanded = true;
                    }
                }
                trigger.setAttribute("aria-expanded", expanded ? "true" : "false");
            });

            var sidebarToggle = document.getElementById("kt_app_sidebar_mobile_toggle");
            var sidebar = document.getElementById("kt_app_sidebar");
            if (sidebarToggle && sidebar) {
                sidebarToggle.setAttribute("aria-expanded", sidebar.classList.contains("drawer-on") ? "true" : "false");
            }
        }

        // Keep Space working on role="button" anchors and support keyboard toggle on hover-enabled KTMenu triggers
        document.addEventListener("keydown", function (ev) {
            var target = ev.target;

            // Space activates a[role="button"] just like native <button>
            if (ev.key === " " && target && target.tagName === "A" && target.getAttribute("role") === "button") {
                ev.preventDefault();
                target.click();
                return;
            }

            // Enter or Space toggles hover-enabled desktop KTMenu triggers without disabling mouse hover
            if ((ev.key === "Enter" || ev.key === " ") && target && target.hasAttribute("data-kt-menu-trigger")) {
                var trigSpec = target.getAttribute("data-kt-menu-trigger") || "";
                if (trigSpec.indexOf("hover") !== -1 && window.matchMedia && window.matchMedia("(min-width: 992px)").matches) {
                    var dropdownEl = target.nextElementSibling;
                    if (dropdownEl && dropdownEl.classList.contains("menu-sub-dropdown") && window.KTMenu) {
                        var menuInst = KTMenu.getInstance(dropdownEl);
                        if (menuInst) {
                            ev.preventDefault();
                            var wasShown = dropdownEl.classList.contains("show");
                            if (wasShown) {
                                menuInst.hide(target);
                            } else {
                                menuInst.show(target);
                            }
                            window.setTimeout(function () {
                                syncExpandedStates();
                                if (!wasShown && dropdownEl.classList.contains("show")) {
                                    var firstItem = getFocusableElements(dropdownEl)[0];
                                    if (firstItem) {
                                        firstItem.focus();
                                    }
                                }
                            }, 30);
                            return;
                        }
                    }
                }
            }

            // Esc closes any open KTMenu dropdown and returns focus to its trigger
            if (ev.key === "Escape") {
                var openDropdown = document.querySelector(".menu-sub-dropdown.show");
                if (openDropdown) {
                    var trigger = document.querySelector('[data-kt-menu-trigger].show') || openDropdown.previousElementSibling;
                    if (window.KTMenu && typeof KTMenu.hideDropdowns === "function") {
                        KTMenu.hideDropdowns();
                    } else {
                        openDropdown.classList.remove("show");
                    }
                    window.setTimeout(function () {
                        syncExpandedStates();
                        if (trigger && typeof trigger.focus === "function") {
                            trigger.focus();
                        }
                    }, 10);
                    return;
                }
                // Close mobile sidebar drawer on Esc
                var sidebar = document.getElementById("kt_app_sidebar");
                if (sidebar && sidebar.classList.contains("drawer-on") && window.KTDrawer) {
                    var drawer = KTDrawer.getInstance(sidebar);
                    if (drawer) {
                        drawer.hide();
                        var toggle = document.getElementById("kt_app_sidebar_mobile_toggle");
                        if (toggle) {
                            window.setTimeout(function () { toggle.focus(); }, 20);
                        }
                    }
                }
                return;
            }

            // Optional ArrowDown/ArrowUp convenience inside an open KTMenu dropdown (Tab still works normally!)
            if ((ev.key === "ArrowDown" || ev.key === "ArrowUp") && target) {
                var dropdown = target.closest(".menu-sub-dropdown.show");
                if (dropdown) {
                    var items = getFocusableElements(dropdown);
                    var idx = items.indexOf(target);
                    if (idx !== -1 && items.length > 0) {
                        ev.preventDefault();
                        var nextIdx = ev.key === "ArrowDown" ? (idx + 1) % items.length : (idx - 1 + items.length) % items.length;
                        items[nextIdx].focus();
                    }
                }
            }
        });

        document.addEventListener("click", function (ev) {
            var trigger = ev.target && ev.target.closest ? ev.target.closest("[data-kt-menu-trigger]") : null;
            var pwdToggle = ev.target && ev.target.closest ? ev.target.closest('[data-password-control="visibility"]') : null;
            if (pwdToggle) {
                window.setTimeout(function () {
                    sweepSemantics(pwdToggle.closest('[data-password-control="container"]'));
                }, 10);
            }
            // Support screen-reader synthetic clicks (e.g. VoiceOver VO+Space) on hover-enabled desktop triggers (>= lg)
            if (trigger && !trigger.classList.contains("menu-accordion") && (trigger.getAttribute("data-kt-menu-trigger") || "").indexOf("hover") !== -1 && ev.detail === 0 && window.matchMedia && window.matchMedia("(min-width: 992px)").matches) {
                var hoverDropdown = trigger.nextElementSibling;
                if (hoverDropdown && hoverDropdown.classList.contains("menu-sub-dropdown") && window.KTMenu) {
                    var hoverInst = KTMenu.getInstance(hoverDropdown);
                    if (hoverInst) {
                        var isOpen = hoverDropdown.classList.contains("show");
                        if (isOpen) {
                            hoverInst.hide(trigger);
                        } else {
                            hoverInst.show(trigger);
                        }
                    }
                }
            }
            window.setTimeout(function () {
                syncExpandedStates();
                if (trigger && !trigger.classList.contains("menu-accordion")) {
                    var dropdown = trigger.nextElementSibling;
                    if (dropdown && dropdown.classList.contains("menu-sub-dropdown") && dropdown.classList.contains("show")) {
                        // Only auto-focus first item if triggered via keyboard/screen-reader (detail === 0)
                        if (ev.detail === 0) {
                            var first = getFocusableElements(dropdown)[0];
                            if (first) {
                                first.focus();
                            }
                        }
                    }
                }
            }, 30);
        });

        // Skip link focuses #kt_app_main cleanly
        document.addEventListener("click", function (ev) {
            var skip = ev.target && ev.target.closest ? ev.target.closest(".sftpgo-skip-link") : null;
            if (skip) {
                var main = document.getElementById("kt_app_main");
                if (main) {
                    ev.preventDefault();
                    main.focus();
                }
            }
        });
    }

    // 5. Keyboard-accessible file chooser buttons for Dropzone regions
    function initDropzoneA11y() {
        document.querySelectorAll(".sftpgo-dz-choose-btn").forEach(function (btn) {
            if (btn.dataset.a11yBound === "1") {
                return;
            }
            btn.dataset.a11yBound = "1";
            btn.addEventListener("click", function (ev) {
                ev.preventDefault();
                ev.stopPropagation();
                var dzId = btn.getAttribute("data-dz-target");
                var dzEl = dzId ? document.getElementById(dzId) : btn.closest(".dropzone");
                if (dzEl && dzEl.dropzone && dzEl.dropzone.hiddenFileInput) {
                    dzEl.dropzone.hiddenFileInput.click();
                } else if (dzEl) {
                    dzEl.click();
                }
            });
        });
    }

    function runAll() {
        sweepSemantics(document);
        initDropzoneA11y();
    }

    document.addEventListener("DOMContentLoaded", function () {
        initModalA11y();
        initKeyboardMenus();
        runAll();

        if (window.$) {
            $(document).on("i18nshow i18nload draw.dt", function () {
                window.setTimeout(runAll, 20);
            });
        }
    });
})();
