/**
 * Mirpur Citizen Portal - Authentication Client Interaction
 * Handles password visibility toggles, client-side validation,
 * and forgot-password honest notice.
 */

document.addEventListener("DOMContentLoaded", function () {
  // -------------------------------------------------------------------------
  // 1. Password Visibility Toggles
  // -------------------------------------------------------------------------
  const eyeIconSvg = `
    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.8" stroke="currentColor" aria-hidden="true" focusable="false">
      <path stroke-linecap="round" stroke-linejoin="round" d="M2.036 12.322a1.012 1.012 0 010-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178z" />
      <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
    </svg>`;

  const eyeSlashIconSvg = `
    <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.8" stroke="currentColor" aria-hidden="true" focusable="false">
      <path stroke-linecap="round" stroke-linejoin="round" d="M3.98 8.223A10.477 10.477 0 001.934 12C3.226 16.338 7.244 19.5 12 19.5c.993 0 1.953-.138 2.863-.395M6.228 6.228A10.45 10.45 0 0112 4.5c4.756 0 8.773 3.162 10.065 7.498a10.523 10.523 0 01-4.293 5.774M6.228 6.228L3 3m3.228 3.228l3.65 3.65m7.894 7.894L21 21m-3.228-3.228l-3.65-3.65m0 0a3 3 0 10-4.243-4.243m4.242 4.242L9.88 9.88" />
    </svg>`;

  document.querySelectorAll(".btn-toggle-pw").forEach(function (button) {
    if (button.dataset.pwToggleBound === "1") return;
    button.dataset.pwToggleBound = "1";
    button.setAttribute("type", "button");

    const controlsId = button.getAttribute("aria-controls");
    const wrapper = button.closest(".auth-input-wrapper") || button.parentElement;
    const targetInput = (controlsId && document.getElementById(controlsId)) || (wrapper ? wrapper.querySelector("input") : null);
    if (!targetInput) return;

    // Remove any accidental duplicate toggle buttons inside the same wrapper
    if (wrapper) {
      const siblingButtons = wrapper.querySelectorAll(".btn-toggle-pw");
      siblingButtons.forEach(function (sib, idx) {
        if (idx > 0) sib.remove();
      });
    }

    const fieldLabel = button.getAttribute("data-field-label") || "password";
    button.setAttribute("aria-pressed", "false");

    button.addEventListener("click", function (e) {
      e.preventDefault();
      e.stopPropagation();

      const isPassword = targetInput.getAttribute("type") === "password";
      if (isPassword) {
        targetInput.setAttribute("type", "text");
        button.innerHTML = eyeSlashIconSvg;
        button.setAttribute("aria-pressed", "true");
        button.setAttribute("aria-label", "Hide " + fieldLabel);
        button.setAttribute("title", "Hide " + fieldLabel);
      } else {
        targetInput.setAttribute("type", "password");
        button.innerHTML = eyeIconSvg;
        button.setAttribute("aria-pressed", "false");
        button.setAttribute("aria-label", "Show " + fieldLabel);
        button.setAttribute("title", "Show " + fieldLabel);
      }
    });
  });

  // -------------------------------------------------------------------------
  // 1.1 Profile Photo File Selection & Preview
  // -------------------------------------------------------------------------
  const photoInput = document.getElementById("signupPhoto");
  const photoLabel = document.getElementById("signupPhotoLabel");
  const photoHint = document.getElementById("signupPhotoHint");
  const photoPreview = document.getElementById("signupPhotoPreview");

  if (photoInput && photoPreview) {
    photoInput.addEventListener("change", function () {
      const file = this.files && this.files[0];
      if (file) {
        if (file.size > 5 * 1024 * 1024) {
          alert("Selected file is larger than 5MB. Please choose a photo under 5MB.");
          this.value = "";
          return;
        }
        if (photoLabel) photoLabel.textContent = file.name;
        if (photoHint) photoHint.textContent = (file.size / 1024).toFixed(1) + " KB (Selected)";

        const reader = new FileReader();
        reader.onload = function (e) {
          photoPreview.innerHTML = `<img src="${e.target.result}" alt="Profile Preview">`;
        };
        reader.readAsDataURL(file);
      }
    });
  }

  // -------------------------------------------------------------------------
  // 2. Alert Notice Helper
  // -------------------------------------------------------------------------
  function showNotice(container, type, message) {
    if (!container) return;
    container.querySelectorAll(".auth-alert").forEach(function (el) {
      el.remove();
    });

    const alert = document.createElement("div");
    alert.className = "auth-alert auth-alert-" + type;
    alert.setAttribute("role", "status");
    alert.setAttribute("aria-live", "polite");

    const iconSvg = `<svg style="width:18px;height:18px;flex-shrink:0;" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>`;

    alert.innerHTML = `${iconSvg}<div>${message}</div>`;
    container.appendChild(alert);
    alert.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // -------------------------------------------------------------------------
  // 3. Validation Helpers
  // -------------------------------------------------------------------------
  function setFieldError(fieldElement, errorMessage) {
    if (!fieldElement) return;
    fieldElement.classList.add("error");
    const input = fieldElement.querySelector(".auth-input");
    if (input) input.classList.add("has-error");

    let errorSpan = fieldElement.querySelector(".field-error-msg");
    if (!errorSpan) {
      errorSpan = document.createElement("small");
      errorSpan.className = "field-error-msg";
      fieldElement.appendChild(errorSpan);
    }
    errorSpan.textContent = errorMessage;
    errorSpan.style.display = "block";
  }

  function clearFieldError(fieldElement) {
    if (!fieldElement) return;
    fieldElement.classList.remove("error");
    const input = fieldElement.querySelector(".auth-input");
    if (input) input.classList.remove("has-error");
    const errorSpan = fieldElement.querySelector(".field-error-msg");
    if (errorSpan) {
      errorSpan.textContent = "";
      errorSpan.style.display = "none";
    }
  }

  // Clear errors when the user types
  document.querySelectorAll(".auth-input").forEach(function (input) {
    input.addEventListener("input", function () {
      const field = input.closest(".auth-field");
      if (field && field.classList.contains("error")) {
        clearFieldError(field);
      }
    });
  });

  // -------------------------------------------------------------------------
  // 4. Citizen Login Client Validation (CNIC or Email)
  // -------------------------------------------------------------------------
  const loginForm = document.getElementById("citizenLoginForm");
  if (loginForm) {
    loginForm.addEventListener("submit", function (e) {
      let isValid = true;
      const identifierField =
        document.getElementById("loginIdentifierField") || document.getElementById("loginCnicField");
      const identifierInput =
        document.getElementById("loginIdentifier") || document.getElementById("loginCnic");
      const passwordField = document.getElementById("loginPasswordField");
      const passwordInput = document.getElementById("loginPassword");

      clearFieldError(identifierField);
      clearFieldError(passwordField);

      const rawIdentifier = identifierInput ? identifierInput.value.trim() : "";
      if (!rawIdentifier) {
        setFieldError(identifierField, "Please enter your CNIC or email address.");
        isValid = false;
      } else if (rawIdentifier.indexOf("@") !== -1) {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawIdentifier)) {
          setFieldError(identifierField, "Please enter a valid 13-digit CNIC or email address.");
          isValid = false;
        }
      } else {
        const rawCnic = rawIdentifier.replace(/[^\d]/g, "");
        if (rawCnic.length !== 13 || !/^[0-9\-\s]+$/.test(rawIdentifier)) {
          setFieldError(identifierField, "Please enter a valid 13-digit CNIC or email address.");
          isValid = false;
        }
      }

      if (!passwordInput.value) {
        setFieldError(passwordField, "Please enter your password.");
        isValid = false;
      }

      if (!isValid) {
        e.preventDefault();
      }
    });
  }

  // -------------------------------------------------------------------------
  // 5. Citizen Signup Client Validation
  // -------------------------------------------------------------------------
  const registerForm = document.getElementById("citizenRegisterForm");
  if (registerForm) {
    registerForm.addEventListener("submit", function (e) {
      let isValid = true;
      const nameField = document.getElementById("signupNameField");
      const nameInput = document.getElementById("signupFullName");
      const cnicField = document.getElementById("signupCnicField");
      const cnicInput = document.getElementById("signupCnic");
      const phoneField = document.getElementById("signupPhoneField");
      const phoneInput = document.getElementById("signupPhone");
      const emailField = document.getElementById("signupEmailField");
      const emailInput = document.getElementById("signupEmail");
      const passwordField = document.getElementById("signupPasswordField");
      const passwordInput = document.getElementById("signupPassword");
      const confirmField = document.getElementById("signupConfirmField");
      const confirmInput = document.getElementById("signupConfirmPassword");

      [nameField, cnicField, phoneField, emailField, passwordField, confirmField].forEach(clearFieldError);

      // 1. Full name
      if (!nameInput.value.trim()) {
        setFieldError(nameField, "Please enter your full name.");
        isValid = false;
      }

      // 2. CNIC
      const rawCnic = cnicInput.value.replace(/[^\d]/g, "");
      if (!rawCnic) {
        setFieldError(cnicField, "Please enter your CNIC.");
        isValid = false;
      } else if (rawCnic.length !== 13) {
        setFieldError(cnicField, "CNIC must be exactly 13 digits (e.g. 82201-1234567-1).");
        isValid = false;
      }

      // 3. Phone number
      const phoneVal = phoneInput.value.replace(/[\s\-()]/g, "");
      if (!phoneVal) {
        setFieldError(phoneField, "Please enter your phone number.");
        isValid = false;
      } else if (!/^(03|\+923|00923)\d{9}$/.test(phoneVal)) {
        setFieldError(phoneField, "Please enter a valid Pakistani mobile number (e.g. 03001234567).");
        isValid = false;
      }

      // 4. Email is required for mandatory verification
      const emailVal = emailInput ? emailInput.value.trim() : "";
      if (!emailVal) {
        setFieldError(emailField, "Please enter your email address.");
        isValid = false;
      } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailVal)) {
        setFieldError(emailField, "Please enter a valid email address.");
        isValid = false;
      }

      // 5. Password
      const pwVal = passwordInput.value;
      if (!pwVal) {
        setFieldError(passwordField, "Please create a password.");
        isValid = false;
      } else if (
        pwVal.length < 8 ||
        !/[A-Z]/.test(pwVal) ||
        !/[a-z]/.test(pwVal) ||
        !/[0-9]/.test(pwVal) ||
        !/[^A-Za-z0-9\s]/.test(pwVal)
      ) {
        setFieldError(
          passwordField,
          "Password must be at least 8 characters and include uppercase, lowercase, number, and special character."
        );
        isValid = false;
      }

      // 6. Confirm password
      const confirmVal = confirmInput.value;
      if (!confirmVal) {
        setFieldError(confirmField, "Please confirm your password.");
        isValid = false;
      } else if (confirmVal !== pwVal) {
        setFieldError(confirmField, "Passwords do not match. Please re-enter.");
        isValid = false;
      }

      if (!isValid) {
        e.preventDefault();
      }
    });
  }
});
