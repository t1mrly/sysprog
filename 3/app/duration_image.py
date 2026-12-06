"""Write a tall PNG one independently rendered group of rows at a time."""
import struct
import zlib

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure


def write_duration(path, ranked, values, names, unit):
    width = 900
    with path.open("wb") as stream:
        def chunk(kind, data):
            stream.write(struct.pack(">I", len(data)) + kind + data)
            stream.write(struct.pack(">I", zlib.crc32(kind + data)))

        groups = (len(ranked) + 79) // 80
        height = len(ranked) * 24 + groups * 80
        stream.write(b"\x89PNG\r\n\x1a\n")
        chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
        compressor = zlib.compressobj()
        for start in range(0, len(ranked), 80):
            keys = ranked[start:start+80]
            # Integer inches and dpi=1 would shrink fonts. Use exact binary fractions.
            fig = Figure(figsize=(width/64, (24*len(keys)+80)/64), dpi=64)
            canvas = FigureCanvasAgg(fig)
            ax = fig.subplots()
            fig.subplots_adjust(left=.32, right=.97, top=.98, bottom=50/(24*len(keys)+80))
            ax.barh(range(len(keys)), [values[k] for k in keys])
            ax.set_yticks(range(len(keys)), [f"{names[k]} ({k[0]})" for k in keys])
            ax.invert_yaxis()
            ax.set_xlim(0, max(1, values[ranked[0]] * 1.05))
            ax.set_xlabel(unit)
            canvas.draw()
            pixels = canvas.buffer_rgba().cast("B")
            for offset in range(0, len(pixels), width*4):
                data = compressor.compress(b"\0" + pixels[offset:offset+width*4].tobytes())
                if data:
                    chunk(b"IDAT", data)
            fig.clear()
        chunk(b"IDAT", compressor.flush())
        chunk(b"IEND", b"")
