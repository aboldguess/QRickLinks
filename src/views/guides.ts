import { html } from 'hono/html'
export const GUIDES = [
  { slug: 'size', title: 'How big should a QR code be?', summary: 'Divide the scanning distance by ten, and never go below 2 cm.', body: html`
    <p>Think about how far away people will be standing. The code should be about one tenth of that distance across.</p>
    <table><tr><th>Where it is</th><th>Distance</th><th>Smallest size</th></tr><tr><td>Business card, menu, box</td><td>20 cm</td><td>2 cm</td></tr><tr><td>Table sign</td><td>50 cm</td><td>5 cm</td></tr><tr><td>Shop window</td><td>1.5 m</td><td>15 cm</td></tr><tr><td>Poster across a hall</td><td>4 m</td><td>40 cm</td></tr></table>
    <h2>Leave space around it</h2><p>Phones find a code by its clear edge. Keep an empty border about four squares wide on every side, with no text or pictures inside it.</p>
    <h2>Send the printer the right file</h2><p>Use the SVG download for print: it stays sharp at any size. Use the PNG for documents, slides and social media.</p>
    <h2>Test before you print a thousand</h2><p>Print one at the real size, put it where it will live, and scan it with an old phone as well as a new one.</p>` },
  { slug: 'colours-and-logos', title: 'Using colours and logos safely', summary: 'Dark code on a light background, and keep the logo in the middle.', body: html`
    <p>A phone needs to tell the squares from the background. Any dark colour on any pale colour works. Two mid-tones do not, even if they look different to you.</p>
    <ul><li>Keep the code darker than the background. Some scanner apps cannot read light codes on dark.</li><li>Avoid gradients and photographs behind the code.</li><li>On shiny or curved surfaces, use black on white and make it bigger.</li></ul>
    <h2>Why a logo does not break it</h2><p>QR codes carry spare information, so part of one can be covered. When you add a logo we switch to the strongest repair level, which can rebuild up to about 30% of the code, and keep the logo to a small square in the middle.</p>
    <p>A simple shape works best. Small text inside a logo will be too tiny to read.</p>` },
  { slug: 'where-to-put-them', title: 'Getting more people to scan', summary: 'Say what they get, put it where they are waiting, and give each place its own code.', body: html`
    <h2>Say what happens next</h2><p>A bare code gives people no reason to act. Add a few words under it: "See the menu", "Book a table", "Get 10% off". You can add these as a caption when you design your code.</p>
    <h2>Put it where people are standing still</h2><p>Tables, counters, queues, waiting rooms and packaging work well. Moving vehicles, tall signs and places with no phone signal do not.</p>
    <h2>Use one code per place</h2><p>Make a separate link for the window, the flyer and the receipt, all going to the same page. Then your results show which one earns its space.</p>
    <h2>Check the page on a phone</h2><p>Nearly everyone who scans is on a phone. If the page is slow or needs zooming, fix that before printing more codes.</p>` },
  { slug: 'product-codes', title: 'QR codes on products and the 2027 change', summary: 'What GS1 Digital Link is and whether you need it.', body: html`
    <p>The organisation behind product barcodes, GS1, is working with retailers so that shop tills can read 2D codes as well as the familiar stripes by the end of 2027. One code can then do two jobs: be scanned at the till and open a web page for the customer.</p>
    <h2>How it works</h2><p>The QR code holds a web address with your product number (GTIN) inside it, such as <span class="break">example.com/x7Kp2q/01/09506000134352</span>. A till that supports it reads the number. A phone opens the page.</p>
    <h2>What you need</h2><ul><li>A product number licensed from GS1 in your country. We cannot issue these.</li><li>A plan that includes product barcodes.</li><li>Ideally your own web address, so the code carries your brand and not ours.</li></ul>
    <h2>Keep the old barcode for now</h2><p>Not every till is ready. Print both until the shops you supply tell you otherwise, and ask them to test a sample before you change your packaging.</p>` },
]
