import { useRef, useState } from 'react';

const MAX_IMAGE_CHARS = 64 * 1024;
const MAX_DIMENSION = 1000;

function clamp(value) {
  return Math.max(0, Math.min(1, value));
}

function cropRect(start, end) {
  const x = Math.min(start.x, end.x);
  const y = Math.min(start.y, end.y);
  return { x, y, width: Math.abs(start.x - end.x), height: Math.abs(start.y - end.y) };
}

export default function CardImageInput({ value, onChange }) {
  const picker = useRef(null);
  const drag = useRef(null);
  const [source, setSource] = useState('');
  const [selection, setSelection] = useState({ x: 0, y: 0, width: 1, height: 1 });
  const [error, setError] = useState('');

  const point = (event) => {
    const bounds = event.currentTarget.getBoundingClientRect();
    return {
      x: clamp((event.clientX - bounds.left) / bounds.width),
      y: clamp((event.clientY - bounds.top) / bounds.height),
    };
  };

  const chooseFile = (file) => {
    setError('');
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      setError('Choose an image file.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setSource(String(reader.result));
      setSelection({ x: 0, y: 0, width: 1, height: 1 });
    };
    reader.onerror = () => setError('The image could not be read.');
    reader.readAsDataURL(file);
  };

  const applyCrop = async () => {
    setError('');
    try {
      const image = new Image();
      image.src = source;
      await image.decode();

      const sx = Math.round(selection.x * image.naturalWidth);
      const sy = Math.round(selection.y * image.naturalHeight);
      const sw = Math.max(1, Math.round(selection.width * image.naturalWidth));
      const sh = Math.max(1, Math.round(selection.height * image.naturalHeight));
      const scale = Math.min(1, MAX_DIMENSION / Math.max(sw, sh));
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(sw * scale));
      canvas.height = Math.max(1, Math.round(sh * scale));
      const context = canvas.getContext('2d');
      if (!context) throw new Error('Image processing is unavailable in this browser.');
      context.drawImage(image, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);

      let output = '';
      for (const quality of [0.78, 0.68, 0.58, 0.48, 0.38]) {
        output = canvas.toDataURL('image/jpeg', quality);
        if (output.length <= MAX_IMAGE_CHARS) break;
      }
      if (output.length > MAX_IMAGE_CHARS) throw new Error('This crop is still too large. Crop a smaller area and try again.');
      onChange(output);
      setSource('');
    } catch (e) {
      setError(e.message || 'The image could not be cropped.');
    }
  };

  return (
    <div className="card-image-input stack">
      {value && !source && (
        <div className="card-image-preview">
          <img src={value} alt="Saved card side" />
          <button type="button" className="btn sm danger" onClick={() => onChange('')}>Remove image</button>
        </div>
      )}
      {source ? (
        <>
          <p className="muted small">Drag over the image to select a crop. Leave it untouched to use the whole image.</p>
          <div
            className="crop-stage"
            onPointerDown={(event) => {
              event.currentTarget.setPointerCapture(event.pointerId);
              drag.current = point(event);
              setSelection({ ...drag.current, width: 0, height: 0 });
            }}
            onPointerMove={(event) => {
              if (!drag.current) return;
              setSelection(cropRect(drag.current, point(event)));
            }}
            onPointerUp={() => {
              drag.current = null;
              if (selection.width < 0.02 || selection.height < 0.02) setSelection({ x: 0, y: 0, width: 1, height: 1 });
            }}
          >
            <img src={source} alt="Crop selected card side" draggable="false" />
            <div className="crop-selection" style={{
              left: `${selection.x * 100}%`,
              top: `${selection.y * 100}%`,
              width: `${selection.width * 100}%`,
              height: `${selection.height * 100}%`,
            }} />
          </div>
          <div className="row wrap">
            <button type="button" className="btn primary" onClick={applyCrop}>Use crop</button>
            <button type="button" className="btn" onClick={() => setSelection({ x: 0, y: 0, width: 1, height: 1 })}>Use full image</button>
            <button type="button" className="btn" onClick={() => setSource('')}>Cancel</button>
          </div>
        </>
      ) : (
        <button type="button" className="btn sm" onClick={() => picker.current?.click()}>
          {value ? 'Replace / scan with camera' : 'Upload / scan with camera'}
        </button>
      )}
      <input ref={picker} type="file" accept="image/*" capture="environment" hidden onChange={(event) => {
        chooseFile(event.target.files?.[0]);
        event.target.value = '';
      }} />
      {error && <div className="error">{error}</div>}
    </div>
  );
}
