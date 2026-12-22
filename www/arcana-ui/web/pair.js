// SPDX-License-Identifier: BSD-2-Clause
// Decode locally. A scan fills the existing form, never follows a URL.
(() => {
	"use strict";
	const scan = document.querySelector("#scan");
	const status = document.querySelector("#scan-status");
	const dialog = document.querySelector("dialog");
	const video = dialog.querySelector("video");
	const guide = document.querySelector("#guide");
	const torch = document.querySelector("#torch");
	const code = document.querySelector("#code");
	const origin = document.currentScript.dataset.origin;
	let active;

	function stop(message = "") {
		const session = active;
		active = null;
		if (session) {
			clearTimeout(session.timer);
			clearTimeout(session.deadline);
			session.stream?.getTracks().forEach(track => track.stop());
		}
		video.srcObject = null;
		torch.hidden = true;
		torch.setAttribute("aria-pressed", "false");
		if (dialog.open)
			dialog.close();
		status.textContent = message;
	}

	function pairingCode(raw) {
		const prefix = origin + "/pair?code=";
		if (typeof raw !== "string" || !raw.startsWith(prefix))
			return null;
		const value = raw.slice(prefix.length);
		return /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/.test(value) ? value : null;
	}

	// The square preview uses object-fit: cover. After a miss, alternate
	// between that visible square and its middle half for small screen codes.
	function crop(session) {
		const w = video.videoWidth, h = video.videoHeight;
		const side = Math.min(w, h) * (session.closeUp ? 0.5 : 1);
		session.closeUp = !session.closeUp;
		const frame = session.frame;
		const size = Math.min(960, Math.max(640, Math.floor(side)));
		if (frame.width !== size)
			frame.width = frame.height = size;
		const ctx = frame.getContext("2d", { alpha: false });
		ctx.drawImage(video, (w - side) / 2, (h - side) / 2,
		    side, side, 0, 0, size, size);
		return frame;
	}

	// Prefer native detection. Some devices advertise QR support but
	// return empty results even on clear frames. Every fifth miss lets
	// the local decoder try alternating crop sizes without a pixel read
	// on every frame. Neither decoder sends images to the console.
	async function detect(session) {
		if (session.reader) {
			try {
				let hits = await session.reader.detect(video);
				if (active !== session || hits.length)
					return hits;
				// Never crop away a foreign or extra code already seen.
				hits = await session.reader.detect(crop(session));
				if (active !== session || hits.length)
					return hits;
				if (++session.misses % 5 || session.nativeOnly)
					return [];
			} catch {
				if (active !== session)
					return [];
				session.reader = null;
			}
		}
		if (!session.reader)
			crop(session);
		try {
			await import("/jsQR.js");
		} catch (error) {
			if (!session.reader)
				throw error;
			// A partial asset update must not break native scanning.
			session.nativeOnly = true;
			return [];
		}
		if (active !== session)
			return [];
		const frame = session.frame;
		const pixels = frame.getContext("2d").getImageData(0, 0,
		    frame.width, frame.height);
		const hit = window.jsQR(pixels.data, frame.width, frame.height);
		return hit ? [{ rawValue: hit.data }] : [];
	}

	async function read(session) {
		if (active !== session)
			return;
		try {
			if (video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA &&
			    video.videoWidth && video.videoHeight) {
				const hits = await detect(session);
				if (active !== session)
					return;
				const value = hits.length === 1 && pairingCode(hits[0].rawValue);
				if (value) {
					stop("Code scanned. Compare it with your device before approving.");
					code.value = value;
					code.form.querySelector("button.primary").focus();
					return;
				}
				if (hits.length)
					guide.textContent = "Show one pairing QR code for this console.";
				else if (session.misses === 10)
					guide.textContent = "Center the whole QR code and hold still.";
			}
			session.timer = setTimeout(() => read(session), 180);
		} catch {
			if (active === session)
				stop("Couldn’t read the camera. Try again or enter the code.");
		}
	}

	async function start() {
		if (active || document.hidden || location.origin !== origin)
			return;
		const session = { frame: document.createElement("canvas"), misses: 0 };
		active = session;
		status.textContent = "";
		guide.textContent = "Allow camera access to scan on this device.";
		try {
			dialog.showModal();
			session.deadline = setTimeout(() => {
				if (active === session)
					stop("Scan timed out. Try again or enter the code.");
			}, 60000);
			if (window.BarcodeDetector) {
				try {
					session.reader = new BarcodeDetector({ formats: ["qr_code"] });
				} catch {
					// Native QR detection is optional.
				}
			}
			const stream = await navigator.mediaDevices.getUserMedia({
				audio: false,
				video: {
					facingMode: { ideal: "environment" },
					width: { ideal: 1920 }, height: { ideal: 1080 }
				}
			});
			// Permission can arrive after Cancel, even during a new scan.
			if (active !== session) {
				stream.getTracks().forEach(track => track.stop());
				return;
			}
			session.stream = stream;
			const track = stream.getVideoTracks()[0];
			track.onended = () => {
				if (active === session)
					stop("Camera stopped. Try again or enter the code.");
			};
			video.srcObject = stream;
			await video.play();
			if (active !== session)
				return;
			const caps = track.getCapabilities?.();
			torch.hidden = !track.applyConstraints || !caps?.torch;
			if (caps?.focusMode?.includes("continuous") && track.applyConstraints)
				track.applyConstraints({ advanced: [{ focusMode: "continuous" }] })
				    .catch(() => {}); // Focus is optional. Keep scanning.
			guide.textContent = "Center the device’s QR code in the frame.";
			read(session);
		} catch (error) {
			if (active === session)
				stop(error.name === "NotAllowedError" ?
				    "Camera access denied. Allow it in site settings or enter the code." :
				    "Camera unavailable. Try again or enter the code.");
		}
	}

	torch.onclick = async () => {
		const session = active;
		const on = torch.getAttribute("aria-pressed") !== "true";
		try {
			await session.stream.getVideoTracks()[0].applyConstraints({
				advanced: [{ torch: on }]
			});
			if (active === session)
				torch.setAttribute("aria-pressed", String(on));
		} catch {
			if (active === session) {
				torch.hidden = true;
				guide.textContent = "Flashlight unavailable. Move to better light.";
			}
		}
	};
	document.querySelector("#cancel").onclick = () => stop();
	dialog.oncancel = event => {
		event.preventDefault();
		stop();
	};
	window.addEventListener("pagehide", () => stop());
	document.addEventListener("visibilitychange", () => {
		if (document.hidden && active)
			stop();
	});

	function init() {
		if (location.protocol !== "https:" || location.origin !== origin) {
			status.textContent = "Open the HTTPS console shown below to scan.";
			return;
		}
		if (navigator.mediaDevices?.getUserMedia && dialog.showModal) {
			scan.onclick = start;
			scan.hidden = false;
			return;
		}
		status.textContent = "This browser can’t scan here. Enter the code or use your phone’s camera app to open the pairing link.";
	}
	init();
})();
