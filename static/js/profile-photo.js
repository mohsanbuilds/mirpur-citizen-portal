/**
 * Mirpur Citizen Portal - Citizen Profile Photograph Controls
 * Provides instant client-side image preview using temporary object URLs,
 * explicit confirmation before upload, clean cancellation, and memory cleanup.
 */
document.addEventListener("DOMContentLoaded", function () {
  const fileInput = document.getElementById("profilePhotoInput");
  const chooseBtn = document.getElementById("profilePhotoChooseBtn");
  const cancelBtn = document.getElementById("profilePhotoCancelBtn");
  const pendingPanel = document.getElementById("profilePhotoPendingPanel");
  const filenameLabel = document.getElementById("profilePhotoSelectedName");
  const clientErrorBox = document.getElementById("profilePhotoClientError");
  const previewImg = document.getElementById("profilePhotoPreviewImg");
  const defaultAvatar = document.getElementById("profilePhotoDefaultAvatar");
  const removeForm = document.getElementById("citizenProfilePhotoRemoveForm");

  if (!fileInput || !chooseBtn || !previewImg || !defaultAvatar) return;

  const MAX_BYTES = 5 * 1024 * 1024;
  const ALLOWED_EXTENSIONS = /\.(jpe?g|png)$/i;
  const originalSrc = previewImg.getAttribute("data-saved-src") || "";
  const hasSavedPhoto = previewImg.getAttribute("data-has-saved") === "1";
  let currentObjectUrl = null;

  function revokeActiveObjectUrl() {
    if (currentObjectUrl) {
      URL.revokeObjectURL(currentObjectUrl);
      currentObjectUrl = null;
    }
  }

  function showClientError(msg) {
    if (!clientErrorBox) return;
    if (msg) {
      clientErrorBox.textContent = msg;
      clientErrorBox.hidden = false;
    } else {
      clientErrorBox.textContent = "";
      clientErrorBox.hidden = true;
    }
  }

  function restoreSavedDisplay() {
    revokeActiveObjectUrl();
    fileInput.value = "";
    if (pendingPanel) pendingPanel.hidden = true;
    if (filenameLabel) filenameLabel.textContent = "";
    if (removeForm) removeForm.hidden = !hasSavedPhoto;

    if (hasSavedPhoto && originalSrc) {
      previewImg.src = originalSrc;
      previewImg.hidden = false;
      defaultAvatar.hidden = true;
    } else {
      previewImg.removeAttribute("src");
      previewImg.hidden = true;
      defaultAvatar.hidden = false;
    }
  }

  chooseBtn.addEventListener("click", function () {
    showClientError("");
    fileInput.click();
  });

  fileInput.addEventListener("change", function () {
    showClientError("");
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      restoreSavedDisplay();
      return;
    }

    if (!ALLOWED_EXTENSIONS.test(file.name || "")) {
      restoreSavedDisplay();
      showClientError("Invalid file extension. Please select a JPG, JPEG, or PNG image.");
      return;
    }

    if (file.size > MAX_BYTES) {
      restoreSavedDisplay();
      showClientError("Selected photograph exceeds the 5 MB size limit. Please choose a smaller image.");
      return;
    }

    revokeActiveObjectUrl();
    currentObjectUrl = URL.createObjectURL(file);
    previewImg.src = currentObjectUrl;
    previewImg.hidden = false;
    defaultAvatar.hidden = true;

    if (filenameLabel) {
      filenameLabel.textContent = file.name + " (" + Math.max(1, Math.round(file.size / 1024)) + " KB)";
    }
    if (pendingPanel) pendingPanel.hidden = false;
    if (removeForm) removeForm.hidden = true;
  });

  if (cancelBtn) {
    cancelBtn.addEventListener("click", function () {
      showClientError("");
      restoreSavedDisplay();
    });
  }

  window.addEventListener("beforeunload", revokeActiveObjectUrl);
});
