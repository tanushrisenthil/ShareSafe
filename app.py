
import hashlib
from collections import Counter
from io import BytesIO

import streamlit as st
from PIL import Image

from streamlit_drawable_canvas import st_canvas

from detection.ocr import extract_text
from detection.detector import detect_sensitive_information
from processing.redaction import redact_image, image_to_bytes



# --------------------------------------------------
# PAGE SETUP
# --------------------------------------------------

st.set_page_config(
    page_title="ShareSafe",
    layout="wide"
)

st.title("ShareSafe")
st.subheader("Your Pre-Share Privacy Check")

st.write(
    "Scan screenshots for sensitive information "
    "and redact it before sharing."
)

st.warning(
    "Automatic detection can miss information. "
    "Always inspect your final image."
)


# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

defaults = {
    "findings": [],
    "extracted_lines": [],
    "scan_signature": None,
    "current_signature": None,
    "canvas_version": 0,
    "redacted_image": None,
    "redacted_signature": None
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


# --------------------------------------------------
# UPLOAD IMAGE
# --------------------------------------------------

uploaded_file = st.file_uploader(
    "Upload your screenshot",
    type=["png", "jpg", "jpeg"]
)

if uploaded_file is None:
    st.info("Upload a screenshot to begin.")
    st.stop()

image_bytes = uploaded_file.getvalue()

image_signature = hashlib.sha256(
    image_bytes
).hexdigest()

try:
    original_image = Image.open(
        BytesIO(image_bytes)
    ).convert("RGB")

except Exception:
    st.error("Unable to open this image.")
    st.stop()

if original_image.width * original_image.height > 20_000_000:
    st.error(
        "Image is too large. Please use a smaller screenshot."
    )
    st.stop()


# --------------------------------------------------
# RESET WHEN IMAGE CHANGES
# --------------------------------------------------

if st.session_state.current_signature != image_signature:

    st.session_state.current_signature = image_signature
    st.session_state.findings = []
    st.session_state.extracted_lines = []
    st.session_state.scan_signature = None
    st.session_state.canvas_version = 0
    st.session_state.redacted_image = None
    st.session_state.redacted_signature = None


# --------------------------------------------------
# ORIGINAL IMAGE
# --------------------------------------------------

st.subheader("1. Original screenshot")

st.image(
    original_image,
    use_container_width=True
)


# --------------------------------------------------
# AUTOMATIC SCAN
# --------------------------------------------------

st.subheader("2. Automatic privacy detection")

include_identifiers = st.checkbox(
    "Check for possible personal identifiers",
    value=True
)

if st.button("Scan screenshot", type="primary"):

    with st.spinner("Scanning screenshot..."):

        extracted_lines = extract_text(original_image)

        findings = detect_sensitive_information(
            extracted_lines,
            include_identifiers=include_identifiers
        )

        # DEBUG: Display detection results
        st.write("Detection results:")

        for finding in findings:
            st.write({
            "category": finding["category"],
            "text": finding["text"],
            "coordinates": finding["coordinates"]
    })

        st.session_state.findings = findings
        st.session_state.extracted_lines = extracted_lines

        st.session_state.extracted_lines = extracted_lines
        st.session_state.findings = findings
        st.session_state.scan_signature = image_signature

        st.session_state.redacted_image = None
        st.session_state.redacted_signature = None

        # Reset manual canvas when rescanning.
        st.session_state.canvas_version += 1

    st.rerun()


if st.session_state.scan_signature != image_signature:
    st.info(
        "Please scan your screenshot before continuing."
    )
    st.stop()


findings = st.session_state.findings


# --------------------------------------------------
# EXPOSURE MAP
# --------------------------------------------------

st.subheader("3. Exposure Map")

if findings:

    category_counts = Counter(
        item["category"] for item in findings
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "Potential risks found",
        len(findings)
    )

    col2.metric(
        "Risk categories",
        len(category_counts)
    )

    for category, count in category_counts.items():
        st.write(f"**{category}:** {count}")

else:

    st.info(
        "No supported patterns were detected. "
        "You can still select areas manually."
    )


# --------------------------------------------------
# AUTOMATIC REDACTION SELECTION
# --------------------------------------------------

st.subheader("4. Select automatic redactions")

selected_ids = []

if findings:

    categories = sorted(
        set(item["category"] for item in findings)
    )

    selected_categories = st.multiselect(
        "Choose categories to redact",
        categories,
        default=categories,
        key=f"categories_{image_signature}"
    )

    for index, finding in enumerate(findings):

        category = finding["category"]

        checked = st.checkbox(
            f"{category}: {finding['text']}",
            value=category in selected_categories,
            key=f"finding_{image_signature}_{index}"
        )

        st.caption(finding["explanation"])

        if checked:
            selected_ids.append(index)


# --------------------------------------------------
# MANUAL REDACTION CANVAS
# --------------------------------------------------

st.subheader("5. Manually select areas to redact")

st.write(
    "Automatic redactions are already applied below. "
    "Click and drag over additional sensitive information "
    "to draw rectangles."
)

MAX_WIDTH = 750

display_scale = min(
    1.0,
    MAX_WIDTH / original_image.width
)

display_width = max(
    1,
    round(original_image.width * display_scale)
)

display_height = max(
    1,
    round(original_image.height * display_scale)
)


# --------------------------------------------------
# CREATE PREVIEW WITH AUTOMATIC REDACTIONS
# --------------------------------------------------

canvas_preview = redact_image(
    original_image=original_image,
    findings=findings,
    selected_ids=selected_ids,
    manual_boxes=[]
)

display_image = canvas_preview.resize(
    (display_width, display_height)
)


# --------------------------------------------------
# DRAWABLE CANVAS
# --------------------------------------------------

canvas_key = (
    f"canvas_{image_signature}_"
    f"{st.session_state.canvas_version}"
)

canvas_result = st_canvas(
    fill_color="rgba(0, 0, 0, 0.35)",
    stroke_color="#FF0000",
    stroke_width=2,
    background_image=display_image,
    drawing_mode="rect",
    width=display_width,
    height=display_height,
    update_streamlit=True,
    key=canvas_key
)


# --------------------------------------------------
# READ MANUAL RECTANGLES
# --------------------------------------------------

manual_boxes = []

if (
    canvas_result is not None
    and canvas_result.json_data is not None
):

    canvas_objects = canvas_result.json_data.get(
        "objects", []
    )

    for obj in canvas_objects:

        if obj.get("type", "").lower() != "rect":
            continue

        left = float(obj.get("left", 0))
        top = float(obj.get("top", 0))

        width = float(obj.get("width", 0))
        height = float(obj.get("height", 0))

        scale_x = float(obj.get("scaleX", 1))
        scale_y = float(obj.get("scaleY", 1))

        actual_width = width * scale_x
        actual_height = height * scale_y

        origin_x = obj.get("originX", "left")
        origin_y = obj.get("originY", "top")

        if origin_x == "center":
            left -= actual_width / 2
        elif origin_x == "right":
            left -= actual_width

        if origin_y == "center":
            top -= actual_height / 2
        elif origin_y == "bottom":
            top -= actual_height

        right = left + actual_width
        bottom = top + actual_height

        # Convert canvas coordinates to original image coordinates.
        x1 = round(
            left * original_image.width / display_width
        )

        y1 = round(
            top * original_image.height / display_height
        )

        x2 = round(
            right * original_image.width / display_width
        )

        y2 = round(
            bottom * original_image.height / display_height
        )

        # Keep coordinates within image boundaries.
        x1 = max(0, min(original_image.width, x1))
        y1 = max(0, min(original_image.height, y1))

        x2 = max(0, min(original_image.width, x2))
        y2 = max(0, min(original_image.height, y2))

        if x2 > x1 and y2 > y1:

            manual_boxes.append(
                (x1, y1, x2, y2)
            )


# --------------------------------------------------
# SIMPLE MANUAL SELECTION STATUS
# --------------------------------------------------

st.caption(
    f"Manual redaction areas selected: {len(manual_boxes)}"
)


# --------------------------------------------------
# CLEAR MANUAL SELECTIONS
# --------------------------------------------------

if st.button("Clear all manual rectangles"):

    st.session_state.canvas_version += 1
    st.session_state.redacted_image = None
    st.session_state.redacted_signature = None

    st.rerun()


# --------------------------------------------------
# GENERATE REDACTED IMAGE
# --------------------------------------------------

st.subheader("6. Generate redacted screenshot")

st.write(
    f"Automatic selections: {len(selected_ids)}"
)

st.write(
    f"Manual selections: {len(manual_boxes)}"
)

if st.button(
    "Generate redacted image",
    type="primary",
    use_container_width=True
):

    result = redact_image(
        original_image=original_image,
        findings=findings,
        selected_ids=selected_ids,
        manual_boxes=manual_boxes
    )

    st.session_state.redacted_image = result
    st.session_state.redacted_signature = image_signature

    st.rerun()


# --------------------------------------------------
# FINAL PREVIEW
# --------------------------------------------------

if (
    st.session_state.redacted_image is not None
    and st.session_state.redacted_signature == image_signature
):

    st.subheader("7. Final review")

    st.success("Redacted image generated.")

    col1, col2 = st.columns(2)

    with col1:

        st.write("Original")

        st.image(
            original_image,
            use_container_width=True
        )

    with col2:

        st.write("Redacted")

        st.image(
            st.session_state.redacted_image,
            use_container_width=True
        )

    output_bytes = image_to_bytes(
        st.session_state.redacted_image
    )

    st.download_button(
        "Download redacted screenshot",
        data=output_bytes,
        file_name="sharesafe_redacted.png",
        mime="image/png",
        use_container_width=True
    )

    st.caption(
        "Inspect the entire exported image before sharing. "
        "Automatic detection is not guaranteed."
    )
