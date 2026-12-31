# Security audit: 93 findings

- Findings 93 (critical 0, high 34, medium 51, low 8). Primitives 0. Facts for the owners 23. Refuted and not security 16.
- Commit `239c2a9c8f4edcaa767fff5c45075f6b02c633f7`. Model `my-provider/coding-model`. Skill `095116d14429`.
- Steps: unit review (49 of 49 units); second check; cross-unit pass; variant search; history lens.
- Not run: cross-unit pass, round 2; lifecycle pass; entry-point pass; dependency reachability; dependency parsers; dependency check.
- Lenses: companion sections in 23 of 49 unit packets; history lens: 10 commits in 2 prompts; stated invariants: 1 in round 1.
- Location check against the checkout: 92 ok, 1 soft, 0 bad.
- Each finding is a source claim of a model; the second check is a model too. Read the code at the cited line before you act.
- For important code, run the audit again into another directory and merge: `final-report.cjs --out <this dir> --also <other dir>`.

## Findings

### 1. HTML asset paths allow arbitrary local file reads

high · confidence high · second check: confirmed · `src/AssetFetcher.php:72` · unit review · F-75c7801ffc

- Attacker: An unauthenticated remote user who controls an HTML image src or orig\_src value passed to mPDF.
- Path: HTML SRC at src/Tag/Img.php:28-30 -&gt; getImage at src/Tag/Img.php:276 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:190 -&gt; local branch at src/AssetFetcher.php:51-53 -&gt; unrestricted read at src/AssetFetcher.php:68-72 -&gt; supported image bytes are retained at src/Image/ImageProcessor.php:724-737 and emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: The local branch checks only readability and the stream-wrapper blacklist. It does not require explicit permission for local access or confine the resolved path to an approved asset root.
- Impact: The attacker can disclose any server-readable supported image, including another tenant's private uploads, in the generated PDF. Other arbitrary local files are also read into the process before image type sniffing rejects them.
- Fix: Make local asset access opt-in and enforce canonical allowed roots before both fopen and content loading; reject file:​// and scheme-less paths when local access is disabled.
- Second check: confirmed. The local branch checks only whether the path can be opened and applies no approved-root policy before file\_get\_contents reads it. Supported image bytes are retained and written into the resulting PDF. (`src/AssetFetcher.php:51-72; src/File/LocalContentLoader.php:8-10; src/Image/ImageProcessor.php:188-240; src/Writer/ImageWriter.php:96-97`) Gain: The defect lets the submitter read any server-readable supported image and disclose its contents in the PDF.. Blast radius: other-tenants.

### 2. Remote asset URLs permit server-side requests to internal hosts

high · confidence high · second check: confirmed · `src/AssetFetcher.php:87` · unit review · F-104c377dbf

- Attacker: An unauthenticated remote user who controls an image or stylesheet URL in HTML passed to mPDF.
- Path: HTML SRC at src/Tag/Img.php:28-30 -&gt; getImage at src/Tag/Img.php:276 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:190 -&gt; remote branch at src/AssetFetcher.php:51-53 -&gt; sendRequest at src/AssetFetcher.php:87 -&gt; attacker-selected connection at src/Http/CurlHttpClient.php:37 or src/Http/SocketHttpClient.php:51-57.
- Missing control: No destination policy restricts HTTP\(S\) asset URLs to approved hosts, ports, or public IP addresses before the request is sent.
- Impact: The attacker can issue blind GET requests to loopback, private, or link-local services and can retrieve internal responses that contain supported images into the resulting PDF.
- Fix: Enforce an allowed scheme, host, and port policy and reject resolved loopback, private, link-local, and otherwise disallowed addresses before every connection and redirect.
- Second check: confirmed. AssetFetcher sends the selected URL directly through the configured HTTP client without validating its host, port, or resolved address. The stream-wrapper check does not provide a destination policy. (`src/AssetFetcher.php:39-53; src/AssetFetcher.php:78-101; src/Http/CurlHttpClient.php:31-37; src/Http/SocketHttpClient.php:36-67`) Gain: The defect permits server-side GET requests to internal, loopback, private, and link-local destinations and returns supported image responses in the PDF.. Blast radius: other-tenants.

### 3. Protocol-relative image URLs bypass the HTTP client through the local-content fallback

high · conditional · confidence high · second check: confirmed · `src/AssetFetcher.php:68` · variant search · X-b4b93518f1

- **Holds if:** PHP's HTTP stream wrapper is available for fopen and file\_get\_contents, for example when allow\_url\_fopen is enabled, and the attacker-selected destination is reachable.
- Attacker: A remote HTML author whose document is rendered by mPDF controls an image SRC and supplies a protocol-relative URL such as //127.0.0.1:port/path.
- Path: Attacker-controlled SRC at src/Mpdf.php:13805-13819 -&gt; protocol-relative reference becomes an absolute HTTP URL at src/Utils/Path.php:20-24 -&gt; src/Tag/Img.php:28-30 and src/Tag/Img.php:276 -&gt; src/Image/ImageProcessor.php:188-190 -&gt; src/AssetFetcher.php:51-53 selects fetchLocalContent because the original //host/path value lacks :// under src/AssetFetcher.php:115-117 -&gt; src/AssetFetcher.php:68 opens the resolved remote URL -&gt; src/AssetFetcher.php:72 -&gt; src/File/LocalContentLoader.php:10 reads the remote URL again.
- Missing control: The local-content fallback does not verify that the actual resolved path is local and applies no host, resolved-address, or port policy; classifying the original protocol-relative reference as local also bypasses the selected HTTP client and any destination policy it implements.
- Impact: The attacker can issue server-side HTTP GET requests to loopback, private, link-local, or internal services on arbitrary ports, independently of the configured mPDF HTTP client.
- Fix: Classify the final resolved path, treat network-path references beginning with // as remote, route every remote path through a destination-validating HTTP client, and never pass a remote path to fetchLocalContent or LocalContentLoader.
- Second check: confirmed. GetFullPath converts the protocol-relative reference to an HTTP URL, but isPathLocal still classifies the original //host/path value as local. AssetFetcher consequently uses fopen and LocalContentLoader rather than the injected HTTP client, bypassing any destination policy that client enforces. (`src/Mpdf.php:13805-13819; src/Utils/Path.php:20-24; src/AssetFetcher.php:49-53,68-72,115-117; src/File/LocalContentLoader.php:8-10; src/ServiceFactory.php:80-94`) Gain: When a restricting HTTP client is configured, a protocol-relative URL bypasses it and restores attacker-selected internal GET access through PHP streams, with disclosure possible when the response is a supported image.. Blast radius: other-tenants.

### 4. Attacker-controlled class selectors cause exponential combination generation

high · confidence high · second check: confirmed · `src/Css/CssMerger.php:124` · unit review · F-64606d4def

- Attacker: A remote user whose HTML and CSS are passed to mPDF controls both the element's CLASS attribute and the class names and depth recorded from stylesheet selectors.
- Path: Attacker CSS -&gt; src/Css/CssParser.php:242-249 records every supplied class and raises maxClassDepth to the attacker-selected count -&gt; attacker HTML CLASS attribute -&gt; src/Css/CssMerger.php:116-124 retains all those classes and requests combinations up to that depth -&gt; src/Utils/Arrays.php:49-54 materializes all k-combinations, producing 2^N-1 entries when N classes are supplied.
- Missing control: There is no hard limit on class count, selector depth, or generated combinations. Filtering against usedClassNames does not bound an attacker who declares the same classes in the CSS, and maxClassDepth attacker-selectably disables the intended depth mitigation.
- Impact: A small HTML/CSS document can exhaust a PHP worker's memory and terminate or stall PDF generation; repeated requests can deny the shared conversion service to other users.
- Fix: Enforce a strict class and combination budget before calling allUniqueSortedCombinations, and preferably match only class combinations actually present in the parsed selector index instead of materializing the full power set.
- Already tracked in the repository: The existing O\(2^N\) memory-issue comment at src/Css/CssMerger.php:117 acknowledges this risk but the implemented filter does not prevent attacker-controlled exponential growth..
- Second check: confirmed. The parser records every supplied class and raises maxClassDepth to the attacker-selected selector class count. The merger then generates every combination up to that depth with no hard class-count or combination limit, allowing 2^N-1 entries. (`src/Css/CssParser.php:239-250; src/Css/CssMerger.php:115-125; src/Utils/Arrays.php:35-56`) Gain: The defect lets a compact document materialize exponentially many class combinations and exhaust a PHP worker.. Blast radius: other-users.

### 5. Cyclic stylesheet imports cause an unbounded fetch and append loop

high · confidence high · second check: confirmed · `src/Css/CssParser.php:144` · unit review · F-9f9470afe0

- Attacker: A remote user who supplies HTML containing an external stylesheet reference and controls the referenced stylesheet server can return a stylesheet that imports itself or forms a cycle with another stylesheet.
- Path: Attacker stylesheet URL -&gt; src/Css/CssParser.php:144-153 enters the import loop and processes the fetched CSS -&gt; src/Css/CssLoader.php:118-123 appends every nested import without canonicalization, deduplication, or a depth/count check -&gt; src/Css/CssParser.php:156-157 removes only one queued item, so a self-import restores the pending count and repeats indefinitely while accumulated CSS grows.
- Missing control: The import queue has no visited-URL set, maximum import count or depth, aggregate byte budget, or overall deadline.
- Impact: One small cyclic stylesheet can keep a worker fetching and appending data until a memory, execution-time, or external resource limit terminates it, consuming shared worker and network capacity.
- Fix: Canonicalize and track fetched stylesheet URLs, reject import cycles, and enforce strict total-import, depth, aggregate-byte, and elapsed-time limits before each additional fetch.
- Second check: confirmed. Every nested import is appended to the queue without canonicalization, deduplication, or a depth or count limit. The parser removes only one queued item per iteration, so a self-import continually restores the pending count and grows the accumulated CSS. (`src/Css/CssParser.php:142-157; src/Css/CssLoader.php:113-128`) Gain: The defect permits cyclic imports to cause unbounded requests and CSS accumulation until an external resource limit terminates the worker.. Blast radius: other-users.

### 6. Large negative image-orientation angles cause a non-terminating loop

high · confidence high · second check: confirmed · `src/Css/NormalizeProperties.php:952` · unit review · F-c40d16a206

- Attacker: A remote party controlling an HTML style attribute or stylesheet that an application passes to mPDF.
- Path: CSS IMAGE-ORIENTATION value -&gt; src/Css/InlineStyleParser.php:26-61 or src/Css/CssParser.php:300-333 -&gt; src/Css/NormalizeProperties.php:98-99 -&gt; src/Css/NormalizeProperties.php:938-954. A value such as -999999999999999999999deg becomes a negative float whose precision is too coarse for adding 360 to change it; still larger values become negative infinity, with the same result.
- Missing control: The normalization loop has no finiteness or range check and does not guarantee that each iteration makes progress.
- Impact: One short CSS declaration can trap a PHP worker until an external timeout, and repeated requests can exhaust the worker pool.
- Fix: Reject non-finite angles and replace the iterative loop with fmod\($angle, 360\), followed by a single addition of 360 when the result is negative.
- Second check: confirmed. The angle is converted directly to a float and normalized with a while loop that only adds 360. For sufficiently large negative finite values the addition does not change the float, and negative infinity also remains unchanged. (`src/Css/NormalizeProperties.php:938-960; src/Css/InlineStyleParser.php:26-61; src/Css/CssParser.php:300-333`) Gain: The defect lets one sufficiently large negative angle hold a worker in an infinite loop until an external timeout.. Blast radius: other-users.

### 7. Negative text-input widths cause an infinite trimming loop

high · confidence high · second check: confirmed · `src/Form.php:231` · cross-unit pass · X-dc9b48d61c

- Attacker: A remote party whose HTML or CSS is rendered by an application using mPDF controls an input element's VALUE and negative CSS WIDTH.
- Path: Negative CSS WIDTH -&gt; src/Tag/Input.php:102-105 converts and accepts it -&gt; src/Tag/Input.php:374-380,405-409 stores the resulting form width -&gt; src/Mpdf.php:9127-9129,7646-7650 passes it to Form -&gt; src/Form.php:225-233 trims until the value is empty, while GetStringWidth\(''\) returns zero at src/Mpdf.php:3615-3617,3743-3747 and zero remains greater than the negative target forever.
- Missing control: The code neither rejects non-positive input widths nor stops the trimming loop when the text becomes empty.
- Impact: One crafted text input can trap a PHP rendering worker indefinitely and deny PDF-generation service to other users.
- Fix: Reject non-positive text-input widths and add a non-empty-text condition to the trimming loop.
- Second check: confirmed. SizeConverter accepts signed widths and Input preserves the negative result. Once trimming reaches an empty string, GetStringWidth returns zero, which remains greater than the negative target, while mb\_substr leaves the empty string unchanged. (`src/SizeConverter.php:45-54; src/Tag/Input.php:102-105,374-409; src/Form.php:225-233; src/Mpdf.php:3743-3747`) Gain: A negative width makes the trimming loop continue after the value becomes empty, monopolizing a rendering worker instead of completing or rejecting the document.. Blast radius: other-users.

### 8. GIF LZW decoder has no decompressed-size limit

high · conditional · confidence high · second check: confirmed · `src/Gif/Lzw.php:65` · unit review · F-52301fc473

- **Holds if:** The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder.
- Attacker: A remote party whose GIF is embedded as a data URI in HTML passed to mPDF controls the compressed LZW codes and the GIF dimensions.
- Path: GIF data URI -&gt; src/Image/ImageProcessor.php:145-148 decodes the bytes -&gt; src/Image/ImageProcessor.php:239-240 selects GIF processing -&gt; src/Image/ImageProcessor.php:1361-1366 invokes the native decoder -&gt; src/Gif/ImageHeader.php:58-69 accepts attacker-controlled dimensions without a decoded-size ceiling -&gt; src/Gif/Image.php:79 passes the compressed stream to deCompress\(\) -&gt; src/Gif/Lzw.php:64-65 buffers every decoded byte until an end code without enforcing any output limit.
- Missing control: Neither deCompress\(\) nor its caller applies a hard decoded-byte limit or checks the growing output against a safely bounded width-times-height value.
- Impact: A compact, otherwise valid LZW stream can expand into a very large string and exhaust the PHP worker's memory, allowing a small submitted GIF to deny PDF service.
- Fix: Add a caller-supplied hard decoded-byte ceiling and reject before $ret grows beyond it, deriving the ceiling from checked image dimensions and a configured image-pixel or decoded-byte limit.
- Second check: confirmed. The native decompression loop appends every decoded byte until an end code without enforcing an output limit. Neither its caller nor the GIF header handling checks the output against a safely bounded decoded size. (`src/Gif/Lzw.php:55-74; src/Gif/Image.php:67-84; src/Gif/ImageHeader.php:52-69; src/Image/ImageProcessor.php:1315-1366`) Gain: The defect permits a compressed GIF stream to expand into an unbounded PHP string and exhaust worker memory.. Blast radius: other-users.

### 9. Unvalidated LZW code size drives attacker-sized initialization

high · conditional · confidence high · second check: confirmed · `src/Gif/Lzw.php:79` · unit review · F-fff632b43f

- **Holds if:** The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder.
- Attacker: A remote party whose GIF is embedded as a data URI in HTML passed to mPDF controls the first LZW image-data byte, which specifies the minimum code size.
- Path: GIF data URI -&gt; src/Image/ImageProcessor.php:145-148 decodes the bytes -&gt; src/Image/ImageProcessor.php:239-240 selects GIF processing -&gt; src/Image/ImageProcessor.php:1361-1366 invokes the native decoder -&gt; src/Gif/Gif.php:61 and src/Gif/Image.php:79 invoke deCompress\(\) -&gt; src/Gif/Lzw.php:79-86 derives ClearCode directly from the attacker byte -&gt; src/Gif/Lzw.php:91-99 initializes Next and Vals up to that attacker-controlled bound.
- Missing control: The LZW minimum code size is not restricted to GIF's valid range of 2 through 8 before being used in bit shifts and array-initialization loop bounds.
- Impact: A code-size byte such as 24 requests 16,777,216 initialization iterations and corresponding growth of two PHP arrays from one tiny GIF, exhausting CPU and memory before the stream can be rejected.
- Fix: Reject SetCodeSize values outside 2 through 8 before any shifts or initialization loops, and make deCompress\(\) immediately return false for such streams.
- Second check: confirmed. SetCodeSize comes directly from the input byte and ClearCode is computed as 1 shifted by that value without enforcing GIF's valid range of 2 through 8. ClearCode then controls initialization assignments to Next and Vals, so a value such as 24 requests 16,777,216 iterations. (`src/Gif/Lzw.php:77-99; src/Gif/Image.php:76-84; src/Image/ImageProcessor.php:1315-1366`) Gain: The defect lets one code-size byte request attacker-sized initialization work and PHP array growth before GIF validity is enforced.. Blast radius: other-users.

### 10. Exhausted GIF LZW input returns literal zero forever

high · conditional · confidence high · second check: confirmed · `src/Gif/Lzw.php:203` · unit review · F-31f66a7b05

- **Holds if:** The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder.
- Attacker: A remote party whose GIF is embedded as a data URI in HTML passed to mPDF controls the LZW stream and can omit the end code and terminate its sub-blocks early.
- Path: GIF data URI -&gt; src/Image/ImageProcessor.php:145-148 decodes the bytes -&gt; src/Image/ImageProcessor.php:239-240 selects GIF processing -&gt; src/Image/ImageProcessor.php:1361-1366 invokes the native decoder -&gt; src/Gif/Gif.php:61 and src/Gif/Image.php:79 invoke deCompress\(\) -&gt; src/Gif/Lzw.php:201-203 returns valid-looking code 0 after input exhaustion without advancing CurBit -&gt; src/Gif/Lzw.php:122-181 repeatedly decodes that zero -&gt; src/Gif/Lzw.php:64-65 appends it to $ret indefinitely.
- Missing control: End-of-input is returned as literal code 0 instead of a terminal error, and the decompression loop has no progress check to detect that GetCode\(\) has stopped advancing.
- Impact: A tiny malformed GIF causes an infinite decode loop and continuous memory growth until a time or memory limit kills or ties up the PHP worker, enabling denial of service against the PDF service.
- Fix: Return -1 instead of 0 when Done is set and CurBit has reached LastBit, so deCompress\(\) exits and rejects the stream for lacking the LZW end code.
- Second check: confirmed. After the terminal zero-length sub-block, GetCode returns literal zero once CurBit reaches LastBit and no longer advances. LZWCommand repeatedly accepts that zero as a normal code while deCompress appends the resulting byte indefinitely. (`src/Gif/Lzw.php:64-65; src/Gif/Lzw.php:122-181; src/Gif/Lzw.php:197-234; src/Image/ImageProcessor.php:1361-1366`) Gain: The defect permits a tiny truncated GIF to cause infinite zero decoding and continuous output-string growth.. Blast radius: other-users.

### 11. cURL client permits unrestricted server-side requests

high · confidence high · second check: confirmed · `src/Http/CurlHttpClient.php:37` · unit review · F-337d6ef44d

- Attacker: A remote party whose HTML or CSS is rendered by an application using mPDF can control an image or stylesheet URL.
- Path: Attacker-controlled SRC at src/Tag/Img.php:28-29 -&gt; src/Tag/Img.php:276 -&gt; src/Image/ImageProcessor.php:190 -&gt; src/AssetFetcher.php:41-53 -&gt; src/AssetFetcher.php:87 -&gt; src/Http/CurlHttpClient.php:31,37 -&gt; src/Http/CurlHttpClient.php:85 executes the request. Optional redirects at src/Http/CurlHttpClient.php:49-50 likewise have no application-level destination validation.
- Missing control: There is no HTTP/HTTPS-only protocol restriction or destination policy rejecting unapproved ports and loopback, private, or link-local targets. When redirects are enabled, the same destination policy is not applied to each redirect.
- Impact: The attacker can make the application host contact internal services that are not reachable from the attacker's network and can invoke non-HTTP handlers supported by the deployed libcurl. Responses accepted as images or stylesheets can also flow back into the rendering pipeline.
- Fix: Restrict initial and redirected requests to HTTP and HTTPS using the cURL protocol options, and enforce an approved host, resolved-address, and port policy before connecting and after every redirect.
- Second check: confirmed. CurlHttpClient initializes cURL directly with the supplied URL and sets no protocol allowlist or destination policy before curl\_exec. Optional redirects likewise have no per-redirect application-level destination validation. (`src/Http/CurlHttpClient.php:25-50; src/Http/CurlHttpClient.php:85-118; src/AssetFetcher.php:78-101`) Gain: The defect permits attacker-selected server-side cURL requests to internal destinations and, where supported by libcurl, non-HTTP protocols.. Blast radius: other-tenants.

### 12. Socket client permits unrestricted server-side requests

high · confidence high · second check: confirmed · `src/Http/SocketHttpClient.php:57` · unit review · F-5354ffa83e

- Attacker: A remote party whose HTML or CSS is rendered by an application using mPDF can control an image or stylesheet URL when the socket HTTP client is selected.
- Path: Attacker-controlled SRC at src/Tag/Img.php:28-29 -&gt; src/Tag/Img.php:276 -&gt; src/Image/ImageProcessor.php:190 -&gt; src/AssetFetcher.php:41-53 -&gt; src/AssetFetcher.php:87 -&gt; src/Http/SocketHttpClient.php:36-51 derives the path, host, and port directly from that URL -&gt; src/Http/SocketHttpClient.php:57 opens the socket -&gt; src/Http/SocketHttpClient.php:63-67 sends the GET request.
- Missing control: No check restricts the URI host, resolved IP address, or caller-selected port before fsockopen connects to the destination.
- Impact: The attacker can issue HTTP requests from the application host to loopback, private, link-local, or otherwise internal services on arbitrary ports, including triggering internal endpoints that respond to GET requests.
- Fix: Before opening the socket, allow only intended HTTP schemes and enforce an approved host, resolved-address, and port policy, rejecting loopback, private, and link-local destinations unless explicitly allowed.
- Second check: confirmed. The socket client derives the host and caller-selected port directly from the URL and passes them to fsockopen without resolving or validating the destination. It then sends the constructed GET request over that socket. (`src/Http/SocketHttpClient.php:28-57; src/Http/SocketHttpClient.php:63-67; src/ServiceFactory.php:80-86`) Gain: The defect permits server-side HTTP GET requests to attacker-selected internal hosts and ports.. Blast radius: other-tenants.

### 13. BMP RLE8 decoding expands unbounded rows beyond the declared image height

high · confidence high · second check: confirmed · `src/Image/Bmp.php:192` · variant search · X-31d3e7e5d1

- Attacker: A remote party controlling the response to a BMP image URL embedded in HTML passed to mPDF controls the RLE8 commands and BMP dimensions.
- Path: HTML IMG SRC -&gt; src/Tag/Img.php:28-29,276 passes the image URL to ImageProcessor -&gt; src/Image/ImageProcessor.php:188-202 fetches and identifies the BMP -&gt; src/Image/ImageProcessor.php:243-245 invokes BMP processing -&gt; src/Image/Bmp.php:24-32 reads the attacker-controlled width, height, and BI\_RLE8 selector -&gt; src/Image/Bmp.php:67-69 calls rle8\_decode\(\) with width but without height or an output ceiling -&gt; src/Image/Bmp.php:197-228 appends encoded runs and attacker-sized newline padding until compressed input is exhausted.
- Missing control: The decoder neither receives the declared height nor limits decoded output to the checked row-stride times height; it also accepts additional rows after the declared image is complete.
- Impact: A tiny BMP with a large row width, height one, and repeated short-run/newline commands can make each few input bytes append nearly a full row, exhausting the shared PHP worker's memory before pixel reconstruction begins.
- Fix: Pass height and a checked row stride into rle8\_decode\(\), reject runs or padding that exceed the exact expected decoded size, and reject encoded rows beyond the declared height.
- Second check: confirmed. \_getBMPimage supplies only width to rle8\_decode, never height or an output ceiling. Each unaligned row can be padded by nearly lineWidth bytes and decoding continues until compressed input is exhausted, irrespective of the declared height. (`src/Image/Bmp.php:24-33,67-69,192-230; src/Image/ImageProcessor.php:243-245,1421-1438`) Gain: A compact malformed RLE8 stream can allocate many undeclared rows, providing substantial memory amplification before reconstruction reads only the declared height.. Blast radius: other-users.

### 14. BMP RLE4 decoding builds an unbounded pixel array beyond the declared image height

high · confidence high · second check: confirmed · `src/Image/Bmp.php:241` · variant search · X-67808be5e1

- Attacker: A remote party controlling the response to a BMP image URL embedded in HTML passed to mPDF controls the RLE4 commands and BMP dimensions.
- Path: HTML IMG SRC -&gt; src/Tag/Img.php:28-29,276 passes the image URL to ImageProcessor -&gt; src/Image/ImageProcessor.php:188-202 fetches and identifies the BMP -&gt; src/Image/ImageProcessor.php:243-245 invokes BMP processing -&gt; src/Image/Bmp.php:24-32 reads the attacker-controlled width, height, and BI\_RLE4 selector -&gt; src/Image/Bmp.php:70-71 calls rle4\_decode\(\) with width but without height or an output ceiling -&gt; src/Image/Bmp.php:247-284 grows the pixel array for every run and newline padding operation -&gt; src/Image/Bmp.php:287-294 creates an additional decoded string from that array.
- Missing control: The decoder has no height or decoded-pixel ceiling and does not enforce the expected row-stride times height, allowing encoded newlines to create unlimited extra rows.
- Impact: A compact height-one BMP can repeatedly expand a few bytes into nearly a full row of PHP array entries and then another output string, exhausting a shared worker's memory.
- Fix: Pass height and checked row dimensions into rle4\_decode\(\), bound the pixel array to the declared image size before every append or padding loop, and reject surplus rows or commands.
- Second check: confirmed. rle4\_decode receives width but not height, appends pixels for every run, and pads on every newline without any decoded-size ceiling. It subsequently counts the entire array and constructs another output string before the caller's height-bounded reconstruction. (`src/Image/Bmp.php:24-33,70-72,241-295; src/Image/ImageProcessor.php:243-245,1421-1438`) Gain: A small RLE4 payload can grow a large PHP pixel array across undeclared rows and then allocate an additional packed output string, exhausting a worker's memory.. Blast radius: other-users.

### 15. Malformed JPEG ICC length causes an infinite loop

high · confidence high · second check: confirmed · `src/Image/ImageProcessor.php:704` · unit review · F-c309a752c3

- Attacker: A remote party whose JPEG bytes are passed to mPDF controls the length field preceding an ICC\_PROFILE marker.
- Path: JPEG bytes -&gt; ICC\_PROFILE scan at src/Image/ImageProcessor.php:698 -&gt; attacker-controlled segment length minus 16 at src/Image/ImageProcessor.php:700 -&gt; offset reset to or before the current marker at src/Image/ImageProcessor.php:704 -&gt; the next strpos\(\) at src/Image/ImageProcessor.php:698 finds the same marker indefinitely.
- Missing control: The parser does not require a nonnegative profile length or verify that the new search offset advances beyond the current marker.
- Impact: A tiny JPEG can occupy a PHP worker indefinitely, or until an external timeout kills it; repeated submissions can exhaust the available worker pool.
- Fix: Reject ICC segment lengths below 16 and require the computed offset to be greater than the current marker position before continuing.
- Second check: confirmed. The ICC profile length is calculated from attacker-controlled bytes and subtracts 16 without validation. A sufficiently small length sets the next strpos\(\) offset to or before the current marker, so the same marker is found repeatedly; the earlier header parser does not validate markers after the first frame header. (`src/Image/ImageProcessor.php:484-500; src/Image/ImageProcessor.php:696-705`) Gain: A malformed ICC segment length can make the parser revisit the same marker indefinitely and occupy a rendering worker.. Blast radius: other-users.

### 16. Repeated gradients allow attacker-controlled unbounded expansion

high · confidence high · second check: confirmed · `src/Image/Svg.php:673` · unit review · F-ed580e81d6

- Attacker: A remote party supplying an SVG with spreadMethod="repeat" or "reflect" and a very short linear or radial gradient axis.
- Path: Gradient coordinates and spreadMethod are read from the SVG \(src/Image/Svg.php:3498-3525\), and a referencing shape reaches svgGradient\(\) \(src/Image/Svg.php:1352-1358\). For a linear gradient with x1=0 and a very small positive x2, each pass through src/Image/Svg.php:673-705 advances only that small distance while appending another complete set of stops; the backward and radial loops at src/Image/Svg.php:709-752 and src/Image/Svg.php:957-981 have the same missing bound.
- Missing control: The spread loops have no maximum repetition count, generated-stop limit, memory budget, or minimum axis length. Their work is controlled directly by the supplied gradient geometry.
- Impact: A short SVG can request millions or billions of iterations and generated stops, consuming CPU and memory until the rendering worker becomes unavailable.
- Fix: Calculate the required repetition count before generating stops and reject or simplify gradients exceeding a small fixed output budget. Apply the same bound to every forward, backward, linear, and radial spread loop.
- Second check: confirmed. The spread loops terminate only when geometric intersection tests leave the unit box, with no repetition or generated-stop budget. Advancing the gradient offset by one changes the tested position by the attacker-controlled axis length or radius, permitting extreme expansion from a short SVG. (`src/Image/Svg.php:527-535; src/Image/Svg.php:663-752; src/Image/Svg.php:950-981; src/Image/Svg.php:1352-1358`) Gain: A very short gradient axis can force attacker-selected numbers of iterations and generated gradient stops, exhausting CPU and memory.. Blast radius: other-users.

### 17. Zero-radius radial gradients cause an infinite loop

high · confidence high · second check: confirmed · `src/Image/Svg.php:943` · unit review · F-9a3b75863d

- Attacker: A remote party supplying an SVG containing a radialGradient with r="0" and a shape that references that gradient.
- Path: The gradient radius is accepted from the SVG \(src/Image/Svg.php:3529-3560\), and a fill reference invokes svgGradient\(\) \(src/Image/Svg.php:1352-1358\). With the default focal point equal to the center \(src/Image/Svg.php:853-862\) and r=0 \(src/Image/Svg.php:928\), the loop condition at src/Image/Svg.php:943 is always 0 &gt;= 0, while the updates at src/Image/Svg.php:945-946 never change either coordinate.
- Missing control: Nonpositive radii are not rejected or handled as an empty gradient, and the focal-point normalization loop has no terminating special case or iteration bound.
- Impact: One small SVG can occupy a PHP worker indefinitely until an external timeout intervenes. Repeated requests can exhaust a rendering pool and deny service.
- Fix: Return an empty gradient when the radius is not positive, and replace the iterative normalization with a bounded calculation or enforce a strict iteration cap.
- Second check: confirmed. With coincident points and r=0, the loop condition is always 0 &gt;= 0 and both coordinate updates subtract zero. No nonpositive-radius special case or iteration bound interrupts the loop. (`src/Image/Svg.php:829-862; src/Image/Svg.php:928; src/Image/Svg.php:939-947; src/Image/Svg.php:3529-3560`) Gain: Setting the radius to zero with the default focal point causes a nonterminating loop that occupies a PHP worker.. Blast radius: other-users.

### 18. Custom SVG entity expansion permits exponential memory exhaustion

high · confidence high · second check: confirmed · `src/Image/Svg.php:3121` · unit review · F-5c0f4b02b6

- Attacker: A remote party whose SVG markup is rendered by an application using mPDF; the attacker controls entity declarations and references placed after the opening &lt;svg&gt; tag.
- Path: ImageSVG\(\) preprocesses the input and calls mergeStyles\(\) \(src/Image/Svg.php:3098-3104\). In-root entity declarations make DOM parsing fail and return the original markup \(src/Image/Svg.php:3021-3023\), after which the declarations are collected \(src/Image/Svg.php:3116-3119\) and substituted throughout the document, including later declarations \(src/Image/Svg.php:3120-3122\), before xml\_parse\(\) is reached \(src/Image/Svg.php:3311\).
- Missing control: There is no rejection of entity declarations and no limit on entity depth, reference count, or expanded bytes. Sequential substitution allows each definition to multiply the contents of later definitions.
- Impact: Nested definitions can expand exponentially from a small SVG, exhausting memory and CPU and terminating or occupying a rendering worker. Repeated submissions can deny shared PDF-generation capacity.
- Fix: Reject DOCTYPE and ENTITY declarations before mergeStyles\(\), or remove this custom expansion. If entities are required, disable external entities and enforce strict depth, reference, and expanded-size limits before parsing continues.
- Second check: confirmed. After DOM parsing fails on in-root declarations, ImageSVG\(\) collects them and performs global sequential substitutions without any depth or output-size limit. Forward-reference chains are repeatedly expanded by later substitution passes, allowing exponential growth before xml\_parse\(\). (`src/Image/Svg.php:3019-3024; src/Image/Svg.php:3096-3104; src/Image/Svg.php:3116-3122; src/Image/Svg.php:3311`) Gain: Chained custom entities can expand exponentially before XML parsing, exhausting worker memory and CPU from a small document.. Blast radius: other-users.

### 19. Nested SVG images allow local image disclosure

high · confidence high · second check: confirmed · `src/Image/Svg.php:286` · variant search · X-947987b510

- Attacker: An unauthenticated remote user who controls SVG content processed by mPDF and its nested image element's xlink:href value.
- Path: SVG image xlink:href at src/Image/Svg.php:277 -&gt; getImage at src/Image/Svg.php:286 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:188-190 -&gt; unrestricted local read at src/AssetFetcher.php:51-53,68-72 -&gt; supported raster image bytes retained at src/Image/ImageProcessor.php:724-737 -&gt; bytes emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: Nested SVG image references are resolved and loaded locally without explicit local-access permission or confinement to approved asset roots.
- Impact: A malicious SVG can cause readable server-local supported raster images, including another tenant's private uploads, to be embedded in the resulting PDF.
- Fix: Apply the central local-access opt-in and canonical allowed-root checks in AssetFetcher before fopen and content loading for nested SVG images as well as top-level assets.
- Second check: confirmed. Svg::svgImage passes xlink:href directly to ImageProcessor, whose shared fetcher performs unrestricted local reads. The allowvector=false argument prevents nested vector images only; it does not stop local raster disclosure. (`src/Image/Svg.php:258-286,349-363,3847-3852; src/Image/ImageProcessor.php:188-208; src/AssetFetcher.php:51-53,68-72`) Gain: The party can embed a readable supported server-local raster image inside the rendered SVG and recover it from the PDF.. Blast radius: other-tenants.

### 20. CSS background images allow local image disclosure

high · confidence high · second check: confirmed · `src/Mpdf.php:2190` · variant search · X-18c8c1d07a

- Attacker: An unauthenticated remote user who controls a background-image URL in HTML markup or CSS rendered by mPDF.
- Path: Attacker-controlled BACKGROUND-IMAGE at src/Tag/BlockTag.php:911-912 -&gt; Image call at src/Mpdf.php:2189-2190 -&gt; getImage at src/Mpdf.php:8872-8875 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:188-190 -&gt; unrestricted local read at src/AssetFetcher.php:51-53,68-72 -&gt; supported image bytes retained at src/Image/ImageProcessor.php:724-737 -&gt; bytes emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: CSS background image loading has no explicit local-access gate and does not confine resolved local paths to an approved asset root.
- Impact: The attacker can place private server-local supported images, including other tenants' uploads, into rendered page backgrounds and recover them from the PDF.
- Fix: Apply the local-access opt-in and canonical allowed-root validation in AssetFetcher before fopen and LocalContentLoader::load so background images receive the same restriction.
- Second check: confirmed. BlockTag passes the property to SetBackground, which calls Image and then the common ImageProcessor/AssetFetcher path. Neither that path nor the local loader checks an approved asset root before reading and retaining the image. (`src/Tag/BlockTag.php:911-915; src/Mpdf.php:2186-2194,8870-8875; src/Image/ImageProcessor.php:188-190; src/AssetFetcher.php:51-53,68-72`) Gain: The author can place a readable supported local image in the page background and recover it from the PDF.. Blast radius: other-tenants.

### 21. CSS list markers allow local image disclosure

high · confidence high · second check: confirmed · `src/Mpdf.php:15425` · variant search · X-4354ea9b61

- Attacker: An unauthenticated remote user who controls a list-style-image URL in HTML markup or CSS rendered by mPDF.
- Path: LIST-STYLE-IMAGE assigned at src/Mpdf.php:18416-18417 -&gt; list marker processing at src/Tag/BlockTag.php:1043 -&gt; attacker-controlled listitemimage passed to getImage at src/Mpdf.php:15394-15425 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:188-190 -&gt; unrestricted local read at src/AssetFetcher.php:51-53,68-72 -&gt; supported image bytes retained at src/Image/ImageProcessor.php:724-737 -&gt; bytes emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: List-marker images can load arbitrary local paths without explicit local-access permission or an approved-root check.
- Impact: The attacker can disclose readable private supported images as list markers in the generated PDF.
- Fix: Enforce local-access opt-in and canonical approved-root validation in AssetFetcher before opening or reading list-marker image paths.
- Second check: confirmed. The CSS value is propagated to \_setListMarker, stripped from url\(...\) syntax, and passed directly to ImageProcessor. AssetFetcher then permits an unrestricted local read and the resulting raster data is available for PDF emission. (`src/Mpdf.php:15386-15425,18416-18417; src/Tag/BlockTag.php:1040-1043; src/Image/ImageProcessor.php:188-190; src/AssetFetcher.php:51-53,68-72`) Gain: The author can disclose a readable supported local image as a list marker in the generated PDF.. Blast radius: other-tenants.

### 22. PDF protection defaults to brute-forceable 40-bit encryption

high · confidence high · second check: confirmed · `src/Pdf/Protection.php:103` · unit review · F-905180c7c3

- Attacker: An offline attacker has a copy of an mPDF-protected PDF and controls the encrypted file bytes submitted to password-recovery tooling, but does not know its password.
- Path: Caller omits the length argument -&gt; 40-bit default at src/Pdf/Protection.php:103 -&gt; five-byte encryption key selected at src/Pdf/Protection.php:313-318 and src/Pdf/Protection.php:335 -&gt; fixed padding encrypted into the public U value at src/Pdf/Protection.php:298-299 and emitted at src/Writer/MetadataWriter.php:817-819 -&gt; offline candidate keys are tested against that known plaintext.
- Missing control: The API defaults to and permits a 40-bit keyspace instead of enforcing a contemporary minimum encryption strength.
- Impact: An exhaustive 2^40 key search can recover the file key regardless of password strength and decrypt the document's protected strings and streams.
- Fix: Make 128 bits the minimum for new documents and require an explicit legacy opt-in for 40-bit output; preferably implement AES-256-based PDF protection.
- Second check: confirmed. Both public APIs default to length 40, which selects a five-byte encryption key. In that mode U is RC4 applied by that key to fixed public padding and is emitted in the PDF, providing a direct offline candidate-key verifier. (`src/Mpdf.php:23388-23390; src/Pdf/Protection.php:103-117; src/Pdf/Protection.php:282-300; src/Pdf/Protection.php:313-337; src/Writer/MetadataWriter.php:806-819`) Gain: The default 40-bit mode permits recovery of the five-byte file key by exhaustive key search independently of password strength, followed by document decryption.. Blast radius: other-users.

### 23. Unbounded cmap range expansion enables CPU exhaustion

high · confidence high · second check: confirmed · `src/TTFontFile.php:1080` · unit review · F-0b74704c70

- Attacker: A remote or low-privilege party whose crafted TrueType font is passed to mPDF by an application controls the cmap group count and character ranges.
- Path: Font-controlled nGroups and startCharCode/endCharCode are read at src/TTFontFile.php:1065-1072 -&gt; extractInfo\(\) iterates every declared code point at src/TTFontFile.php:1080 and populates maps at src/TTFontFile.php:1085-1087. makeSubsetSIP\(\) repeats the defect at src/TTFontFile.php:4047-4064, and format-4 cmap ranges are likewise expanded without a work budget at src/TTFontFile.php:4685-4707.
- Missing control: The group count and ranges are not checked against the remaining table bytes, Unicode's upper bound, or a total expansion budget. In particular, the format-12 $limit computed at src/TTFontFile.php:1062 does not bound either loop.
- Impact: One small group spanning 0 through 0xffffffff causes approximately 4.29 billion iterations even though mappings above 0x30000 are discarded. This can monopolize a shared PHP worker with negligible attacker input, delaying PDF generation for other users.
- Fix: Reject group counts exceeding the remaining table bytes divided by 12, require ordered ranges within 0x10ffff, and impose a total expanded-mapping limit before iterating. Apply equivalent table-length and range-work validation to the duplicate cmap parsers.
- Second check: confirmed. The format-12 loops trust nGroups and every startCharCode/endCharCode range, while the computed table limit is unused. The 0x30000 filter only discards mappings after iteration and therefore does not bound the approximately 4.29 billion iterations requested by a 0-to-0xffffffff range. (`src/TTFontFile.php:1061-1089; src/TTFontFile.php:4042-4066; src/TTFontFile.php:4685-4707`) Gain: A compact cmap declaration can request billions of iterations and substantial map allocation, monopolizing or terminating a shared rendering worker.. Blast radius: other-users.

### 24. Unbounded anchor bookmark level causes memory exhaustion

high · conditional · confidence high · second check: confirmed · `src/Tag/A.php:20` · unit review · F-fe2d01c40f

- **Holds if:** The deployment enables anchor2Bookmark for an mPDF instance that renders less-trusted HTML.
- Attacker: A remote party whose HTML is rendered by mPDF and who controls an anchor's NAME and LEVEL attributes.
- Path: HTML attributes -&gt; src/Mpdf.php:13849-13854 passes them to the tag -&gt; src/Tag/A.php:15-24 stores LEVEL without numeric validation or a maximum -&gt; src/Mpdf.php:7153 creates the bookmark -&gt; src/Writer/BookmarkWriter.php:40-47 inserts an array entry for every skipped level.
- Missing control: LEVEL is not required to be a bounded, nonnegative integer before it controls the bookmark writer's expansion loop.
- Impact: One short anchor with a very large level can consume extreme CPU and memory, terminating or tying up a shared PDF-generation worker.
- Fix: Validate LEVEL as an integer and reject or clamp it to a small supported maximum before storing bklevel.
- Second check: confirmed. LEVEL is copied without numeric validation or a maximum and reaches Bookmark\(\) unchanged. BookmarkWriter then appends entries in a while loop until the requested level is reached, and the default-off configuration does not provide a bound when the stated opt-in condition holds. (`src/Config/ConfigVariables.php:180-184; src/Tag/A.php:12-24; src/Mpdf.php:23395-23423; src/Writer/BookmarkWriter.php:39-47`) Gain: A very large numeric LEVEL makes the bookmark writer allocate one synthetic bookmark entry per skipped level, exhausting CPU and memory from one short anchor.. Blast radius: other-users.

### 25. Opt-in annotation attachments allow arbitrary local file disclosure

high · conditional · confidence high · second check: confirmed · `src/Tag/Annotation.php:54` · unit review · F-d85947fc49

- **Holds if:** The deployment enables allowAnnotationFiles for an mPDF instance that renders less-trusted HTML and returns the generated PDF to that party.
- Attacker: A remote party who controls annotation HTML attributes and can receive the PDF generated from that HTML.
- Path: Annotation FILE attribute -&gt; src/Tag/Annotation.php:53-54 copies the path unchanged -&gt; src/Tag/Annotation.php:89 serializes it -&gt; src/Mpdf.php:7180 and src/Mpdf.php:9977 propagate it -&gt; src/Writer/MetadataWriter.php:610-615 checks only the global opt-in -&gt; src/Writer/MetadataWriter.php:739-752 reads and embeds the file.
- Missing control: There is no restriction of HTML-supplied attachment paths to an approved directory or caller-approved file set; the global boolean is the only gate.
- Impact: The attacker can embed any PHP-readable local file in the generated PDF and recover its contents, potentially exposing secrets or other principals' data.
- Fix: Resolve attachments against a configured trusted root and require the resolved real path to remain beneath it, rejecting other HTML-supplied paths.
- Already tracked in the repository: CHANGELOG.md:201 records the global opt-in added for this file-embedding path..
- Second check: confirmed. The FILE attribute is propagated unchanged, and the writer checks only the global allowAnnotationFiles boolean. Once enabled, there is no directory or caller-approved-file restriction before file\_get\_contents\(\) reads and embeds the path. (`src/Tag/Annotation.php:53-54; src/Config/ConfigVariables.php:459; src/Writer/MetadataWriter.php:610-615; src/Writer/MetadataWriter.php:739-752`) Gain: The party can name any PHP-readable local file and recover its compressed contents as an embedded PDF attachment.. Blast radius: other-users.

### 26. Unbounded barcode values amplify into massive bar arrays

high · confidence high · second check: confirmed · `src/Tag/BarCode.php:227` · unit review · F-0093cc3f89

- Attacker: A remote party whose HTML is rendered by mPDF and who controls a barcode's CODE and TYPE attributes.
- Path: HTML barcode attributes -&gt; src/Tag/BarCode.php:36 copies the entire CODE value without a length limit -&gt; src/Tag/BarCode.php:223-227 dispatches a C39 barcode to getBarcodeArray -&gt; src/Barcode/Code39.php:107-134 iterates over every input byte and creates roughly ten nested PHP array entries per byte.
- Missing control: No per-barcode or symbology-specific input-length limit bounds the CPU and memory expansion before barcode construction.
- Impact: A modest HTML request containing a long valid C39 value can allocate hundreds of thousands or millions of arrays, exhausting a shared worker's memory and CPU.
- Fix: Reject overlong CODE values before calling getBarcodeArray, using symbology-specific limits and a conservative maximum for variable-width formats.
- Second check: confirmed. BarCode copies the complete CODE value and dispatches it without a length check. Code39 then iterates over every byte and creates nine bar entries plus one spacing entry per character, each as a four-element PHP array. (`src/Tag/BarCode.php:36; src/Tag/BarCode.php:223-229; src/Barcode/Code39.php:103-134`) Gain: A long valid C39 value is amplified into ten nested PHP array entries per input byte without a length limit, allowing a comparatively small request to exhaust worker memory and CPU.. Blast radius: other-users.

### 27. Image-input SRC values allow local image disclosure

high · confidence high · second check: confirmed · `src/Tag/Input.php:218` · variant search · X-0c5213f050

- Attacker: An unauthenticated remote user who controls an input type=image element's SRC or ORIG\_SRC attribute in HTML rendered by mPDF.
- Path: HTML input SRC/ORIG\_SRC at src/Tag/Input.php:145-148 -&gt; getImage at src/Tag/Input.php:218 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:188-190 -&gt; unrestricted local branch and read at src/AssetFetcher.php:51-53,68-72 -&gt; supported image bytes retained at src/Image/ImageProcessor.php:724-737 -&gt; bytes emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: The image-input path reaches local file loading without an explicit local-access permission check or confinement of the canonical path to an approved asset root.
- Impact: The attacker can embed any server-readable supported image, including another tenant's private image uploads, in the generated PDF.
- Fix: Make local asset access opt-in and enforce canonical allowed roots in AssetFetcher before both fopen and content loading; reject file:​// and scheme-less paths when local access is disabled.
- Second check: confirmed. The source reaches ImageProcessor without a local-access decision, and AssetFetcher reads bare local paths through fopen and LocalContentLoader. The stream-wrapper check does not confine local paths, and supported image bytes are subsequently emitted. (`src/Tag/Input.php:145-148,218; src/Image/ImageProcessor.php:188-190; src/AssetFetcher.php:39-53,68-72; src/Writer/ImageWriter.php:96-97`) Gain: The user can embed any known, server-readable supported image in the returned PDF, including images belonging to other tenants.. Blast radius: other-tenants.

### 28. Unbounded table spans permit CPU and memory exhaustion

high · confidence high · second check: confirmed · `src/Tag/Td.php:410` · unit review · F-62b73345aa

- Attacker: A remote party who controls HTML that an application passes to mPDF's WriteHTML\(\) API, including the COLSPAN and ROWSPAN attributes of a table cell.
- Path: Attacker-controlled HTML attributes -&gt; src/Mpdf.php:13829-13854 extracts attribute values without a span limit and dispatches Td::open\(\) -&gt; src/Tag/Td.php:410-425 accepts arbitrarily long digit strings as COLSPAN and ROWSPAN -&gt; src/Tag/Td.php:418-433 performs up to COLSPAN times ROWSPAN iterations and creates an array entry for each covered cell -&gt; src/Tag/Table.php:533-580 also iterates and allocates according to the inflated table dimensions, exhausting CPU or memory.
- Missing control: There is no upper bound on either span, their product, or the resulting table dimensions before the allocation loops. The digit-only regular expressions validate syntax but do not provide a resource limit or prevent numeric conversion to an extremely large value.
- Impact: A very small HTML document can request billions of cell entries, causing the PHP worker to exhaust its memory or execution time and abort PDF generation. Repeated requests can deny the shared PDF-generation service to other users.
- Fix: Parse COLSPAN and ROWSPAN as bounded integers and reject values whose product or resulting row/column counts exceed a conservative configured table-cell limit. Perform these checks before updating nc, storing placeholder cells, or entering either loop.
- Second check: confirmed. The regular expressions validate only that spans contain digits; they impose no magnitude or product limit. The values immediately control the colspan and rowspan allocation loops and inflate dimensions later traversed and padded by Table::close\(\). (`src/Tag/Td.php:409-434; src/Tag/Table.php:533-580`) Gain: Huge digit-only spans can directly drive nested allocation loops and table-wide padding loops, causing billions of operations and cell entries from a tiny document.. Blast radius: other-users.

### 29. HTML watermark images allow local image disclosure

high · confidence high · second check: confirmed · `src/Tag/WatermarkImage.php:35` · variant search · X-aea3e68ca8

- Attacker: An unauthenticated remote user who controls a watermarkimage element's SRC attribute in HTML rendered by mPDF.
- Path: HTML watermark SRC at src/Tag/WatermarkImage.php:11-12 -&gt; SetWatermarkImage at src/Tag/WatermarkImage.php:35 and src/Mpdf.php:13041-13060 -&gt; watermark rendering at src/Mpdf.php:13168 and src/Mpdf.php:10647 -&gt; getImage at src/Mpdf.php:8872-8875 -&gt; fetchDataFromPath at src/Image/ImageProcessor.php:188-190 -&gt; unrestricted local read at src/AssetFetcher.php:51-53,68-72 -&gt; supported image bytes retained at src/Image/ImageProcessor.php:724-737 -&gt; bytes emitted at src/Writer/ImageWriter.php:96-97.
- Missing control: The watermark path reaches local file loading without requiring explicit local access or checking the resolved path against approved asset roots.
- Impact: The attacker can disclose server-readable supported images belonging to other users or tenants as watermarks in the generated PDF.
- Fix: Enforce the local-access opt-in and canonical allowed-root policy centrally in AssetFetcher before opening or loading a local path.
- Second check: confirmed. The tag stores the attacker-selected source and watermark rendering passes it through Image and ImageProcessor to the unrestricted local loader. Footer rendering requires showWatermarkImage, so the otherwise-valid disclosure is conditional on that deployed setting. (`src/Tag/WatermarkImage.php:11-12,35; src/Mpdf.php:10635-10647,13058-13060,13167-13168; src/AssetFetcher.php:51-53,68-72; src/Config/ConfigVariables.php:403`) Gain: The user can disclose a readable supported local image as a watermark in the generated PDF.. Blast radius: other-tenants.

### 30. CSS class combinations allow exponential memory exhaustion

high · confidence high · second check: confirmed · `src/Utils/Arrays.php:53` · unit review · F-e695e77760

- Attacker: A remote user whose HTML and CSS are passed to mPDF for conversion, controlling both a compound CSS selector and an element's CLASS attribute.
- Path: Attacker-controlled stylesheet selector -&gt; src/Css/CssParser.php:242-249 registers every class and sets maxClassDepth to the attacker-selected class count -&gt; attacker-controlled element CLASS attribute -&gt; src/Css/CssMerger.php:116-124 retains those classes and calls allUniqueSortedCombinations\(\) -&gt; src/Utils/Arrays.php:49-53 materializes every C\(n,k\) combination through k=n.
- Missing control: There is no fixed bound on the class count, maxSize, total combination count, or work performed. The maxSize argument is derived from attacker-controlled CSS and therefore does not provide a security limit.
- Impact: A small document with roughly 30 unique classes requests over one billion combinations, exhausting memory or CPU and terminating or tying up PDF workers, denying service to other users.
- Fix: Enforce a conservative fixed limit on input classes and total generated combinations before entering the loops, rejecting inputs that exceed the limit even when maxSize is larger. Generating combinations lazily would additionally reduce peak memory but would not replace the work limit.
- Already tracked in the repository: The existing O\(2^N\) memory-issue comment at src/Css/CssMerger.php:117..
- Second check: confirmed. The class filter retains every attacker-selected used class, while maxClassDepth comes from the same untrusted CSS. Arrays.php then materializes combinations through k=n without any independent bound. (`src/Css/CssParser.php:242-249; src/Css/CssMerger.php:116-124; src/Utils/Arrays.php:49-53`) Gain: The author can force exponential allocation and computation, potentially exhausting a shared PDF worker with roughly 30 classes.. Blast radius: other-users.

### 31. HTML language attribute can inject catalog-level PDF actions

high · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:344` · unit review · F-29bd7df39f

- Attacker: A remote HTML author whose markup is passed to WriteHTML\(\), when the application enables autoLangToFont or otherwise passes an untrusted language value.
- Path: Attacker-controlled HTML lang attribute -&gt; src/Mpdf.php:13245-13267 copies it into LANG -&gt; src/Mpdf.php:18211-18223 assigns it to currentLang/default\_lang without PDF-string validation -&gt; src/Writer/MetadataWriter.php:343-346 interpolates it directly inside /Lang \(...\) in the catalog. A value such as a closing parenthesis followed by /OpenAction and a JavaScript action dictionary therefore becomes PDF syntax.
- Missing control: The language value is not escaped as a PDF literal string or restricted to a language-tag grammar before being written into the catalog.
- Impact: The attacker can add arbitrary catalog entries, including an OpenAction containing PDF JavaScript or an automatic external URI action. This creates stored active content that can run or initiate requests when a victim opens the generated document in a supporting PDF viewer.
- Fix: Serialize currentLang and default\_lang with $this-&gt;writer-&gt;string\(\), and preferably validate them against the expected BCP-47 language-tag syntax.
- Second check: confirmed. The language value flows from LANG into currentLang or default\_lang and is interpolated directly between literal-string parentheses. The escaping performed by BaseWriter::string\(\) is not used, so a closing parenthesis terminates the Lang string. (`src/Mpdf.php:13245-13267; src/Mpdf.php:18211-18223; src/Writer/MetadataWriter.php:343-346; src/Writer/BaseWriter.php:39-45`) Gain: The author can inject catalog-level PDF syntax, including active OpenAction content delivered to a document recipient.. Blast radius: other-users.

### 32. Annotation attachment URLs permit server-side requests and response disclosure

high · conditional · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:741` · variant search · X-47379ad177

- **Holds if:** The rendering application enables allowAnnotationFiles, PHP URL-aware file reads are enabled for the supplied scheme, and the attacker can retrieve the resulting PDF.
- Attacker: An unauthenticated remote user who supplies HTML for a PDF they can retrieve controls the annotation FILE attribute when the application enables annotation attachments.
- Path: HTML annotation FILE at src/Tag/Annotation.php:53-54 -&gt; serialized annotation object at src/Tag/Annotation.php:89 -&gt; object deserialization at src/Mpdf.php:7859-7861 and src/Mpdf.php:9104-9114 -&gt; Annotation call at src/Mpdf.php:7180 -&gt; attacker-controlled file stored in PageAnnots at src/Mpdf.php:9977-9995 -&gt; annotation writing at src/Writer/PageWriter.php:265 -&gt; attachment feature gate passes when enabled at src/Writer/MetadataWriter.php:606-615 -&gt; URL-aware file\_get\_contents request at src/Writer/MetadataWriter.php:739-743 -&gt; response bytes compressed into an embedded PDF attachment at src/Writer/MetadataWriter.php:746-753
- Missing control: The direct file read has no scheme, host, port, resolved-address, or redirect destination policy and bypasses AssetFetcher and StreamWrapperChecker entirely; the allowAnnotationFiles check only enables the feature.
- Impact: The attacker can make the PHP host request loopback, private, link-local, or other internal HTTP services and receive the complete response as an embedded attachment in the generated PDF, without requiring the response to be a supported image.
- Fix: Treat annotation FILE as a local filesystem path and reject URI schemes and remote stream wrappers before file\_get\_contents. If remote attachments are required, fetch them through a destination-validating client that permits only approved HTTP\(S\) hosts, ports, and public resolved addresses and reapplies that policy to every redirect.
- Second check: confirmed. The FILE attribute survives serialization into PageAnnots, and MetadataWriter applies only the allowAnnotationFiles feature gate before calling file\_get\_contents directly. It applies no URL or destination policy and embeds the returned bytes in an EmbeddedFile stream. (`src/Tag/Annotation.php:53-54,89; src/Mpdf.php:7180,9977-9995; src/Writer/MetadataWriter.php:606-615,739-753; src/Config/ConfigVariables.php:459`) Gain: The author can request internal HTTP services and recover their complete nonempty responses as compressed PDF attachments, without a supported-image restriction.. Blast radius: other-tenants.

### 33. Annotation attachments fetch arbitrary URLs and embed internal responses

high · conditional · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:741` · variant search · X-1efe4fa0ef

- **Holds if:** The application enables allowAnnotationFiles, PHP URL reads are enabled for file\_get\_contents, and the generated PDF is returned to the attacker.
- Attacker: A remote HTML author controls an annotation FILE URL when the rendering application enables allowAnnotationFiles.
- Path: Attacker-controlled FILE at src/Tag/Annotation.php:53-54 -&gt; annotation object at src/Tag/Annotation.php:89 -&gt; src/Mpdf.php:7180 -&gt; stored as an annotation file at src/Mpdf.php:9977 -&gt; src/Writer/MetadataWriter.php:610-615 applies only the allowAnnotationFiles feature gate -&gt; src/Writer/MetadataWriter.php:741 reads the attacker-selected URL -&gt; src/Writer/MetadataWriter.php:746-752 compresses and embeds the response in the PDF.
- Missing control: Before file\_get\_contents, there is no rejection of remote URLs or stream wrappers and no scheme, host, resolved-address, or port restriction.
- Impact: The attacker can trigger requests to internal HTTP services and read their responses from the generated PDF, including internal data reachable only from the application host.
- Fix: Reject URLs and stream wrappers for annotation attachments before file\_get\_contents, or route explicitly supported remote attachments through the same destination-validating fetch policy used for other remote assets.
- Second check: confirmed. MetadataWriter reads the annotation's attacker-controlled file directly with file\_get\_contents after checking only whether attachments are enabled. No scheme, host, port, resolved-address, or redirect policy intervenes before the response is compressed and embedded. (`src/Tag/Annotation.php:53-54; src/Mpdf.php:9977-9995; src/Writer/MetadataWriter.php:610-615,739-753; src/Config/ConfigVariables.php:459`) Gain: The author can issue requests to internal services and extract arbitrary nonempty response bytes from the generated PDF attachment.. Blast radius: other-tenants.

### 34. Imported links copy active annotation entries from untrusted PDFs

high · conditional · confidence medium · second check: confirmed · `src/Writer/MetadataWriter.php:569` · unit review · F-de282102fd

- **Holds if:** The installed FPDI version populates importedLink.pdfObject with the source PDF's original annotation dictionary, as this writer and the repository's imported-link tests assume.
- Attacker: A remote party who supplies a PDF that an application imports and incorporates into a document delivered to another user.
- Path: Attacker-controlled PDF annotation with a valid external URI action and an additional JavaScript action -&gt; src/FpdiTrait.php:162-165 imports external links by default -&gt; inferred FPDI handoff places the original annotation dictionary in importedLink.pdfObject -&gt; src/Writer/MetadataWriter.php:565-571 emits a URI action and then copies every original dictionary name and value, including /AA or replacement /A entries, into the generated annotation.
- Missing control: There is no allowlist of benign link presentation attributes; action-bearing and structural entries are copied instead of regenerating only the intended URI link.
- Impact: JavaScript or other active actions embedded in the source annotation survive into a newly generated trusted PDF and can trigger on viewer events such as opening, clicking, or pointer interaction.
- Fix: Allowlist only required benign attributes such as flags, border, color, highlighting, and QuadPoints. Always regenerate /A as the validated URI action and never copy /A, /AA, /Next, or unrelated structural entries.
- Second check: confirmed. After writing the intended URI action, the writer copies every entry from the original annotation dictionary without an allowlist. This preserves AA and permits an original A entry to replace the newly written action. (`src/FpdiTrait.php:162-165; src/Writer/MetadataWriter.php:565-572; tests/Mpdf/FpdiTest.php:428-516`) Gain: Additional annotation actions such as AA entries or a replacement A action survive into the output PDF.. Blast radius: other-users.
- Also reported as: X-de282102fd (cross-unit pass).

### 35. Mutable action tags permit unreviewed CI code execution

medium · confidence high · second check: confirmed · `.github/workflows/coverage.yml:31` · unit review · F-91a1571637

- Attacker: An attacker who compromises an action publisher's repository or tag-update credentials, particularly the third-party shivammathur/setup-php publisher.
- Path: A push or pull-request workflow starts at .github/workflows/coverage.yml:5-9 -&gt; the mutable shivammathur/setup-php@​v2 reference at .github/workflows/coverage.yml:31 resolves to whatever commit the tag then names -&gt; that code executes in the trusted CI job. The same setup-php reference is consumed at cs.yml:32, snapshots.yml:33, static-analysis.yml:33, and tests.yml:45.
- Missing control: The workflows do not bind action execution to reviewed full commit SHAs, so a publisher can change the code consumed without any change to this repository.
- Impact: Unreviewed attacker code can execute on trusted runners, tamper with validation results and artifacts, and access the checkout and whatever credentials are available to the job.
- Fix: Pin every actions/\* and shivammathur/setup-php reference to a reviewed full commit SHA and update those pins through deliberate reviewed changes.
- Second check: confirmed. The workflows execute shivammathur/setup-php@​v2 rather than a full commit SHA, so the consumed code can change without any repository review. The same mutable reference appears in all five workflows. (`.github/workflows/coverage.yml:5-9; .github/workflows/coverage.yml:30-36; .github/workflows/tests.yml:44-51`) Gain: The attacker obtains unreviewed code execution in this repository's trusted CI jobs, including access to their checkouts and available job credentials.. Blast radius: other-users.

### 36. Composer install makes the default cache directory world-writable

medium · conditional · confidence high · second check: confirmed · `composer.json:69` · unit review · F-47274873e6

- **Holds if:** The installation executes this root-package post-install script and uses the resulting default tmp/ directory on a host with untrusted local accounts.
- Attacker: An unprivileged local OS user on a shared POSIX host can create, rename, and delete entries beneath the Composer-chmodded tmp/ directory without otherwise having permission to modify the application.
- Path: Composer install grants mode 0777 to tmp/ \(composer.json:68-70\) -&gt; the attacker renames an existing tmp/mpdf directory or pre-creates tmp/mpdf as a regular file -&gt; the default configuration selects tmp/ \(src/Config/ConfigVariables.php:455\) -&gt; ServiceFactory constructs caches at tmp/mpdf and tmp/mpdf/ttfontdata \(src/ServiceFactory.php:73-76\) -&gt; Cache::createBasePath rejects the attacker-controlled non-directory \(src/Cache.php:30-38\) and the constructor throws \(src/Cache.php:20-22\), preventing default mPDF initialization.
- Missing control: The install script gives every local account directory-entry modification rights instead of restricting the temporary cache to the runtime user or a controlled runtime group.
- Impact: A local attacker can persistently deny PDF generation to other users of the default installation by replacing tmp/mpdf with a non-directory; the same permissions also permit deletion and poisoning of shared cache entries.
- Fix: Remove the world-writable install hook and use a dedicated temporary directory owned by the runtime user with mode 0700, or use mode 0770 with correctly configured runtime-group ownership.
- Already tracked in the repository: The 0777 post-install behavior is recorded in AGENTS.md:16 and CHANGELOG.md:290..
- Second check: confirmed. The install script explicitly grants mode 0777 without a sticky bit, allowing other local accounts to rename or create entries. Cache construction rejects a non-directory base path and throws, making the denial persistent until repaired. (`composer.json:67-70; src/Config/ConfigVariables.php:455; src/ServiceFactory.php:73-76; src/Cache.php:20-22; src/Cache.php:30-38`) Gain: The attacker can replace or pre-create tmp/mpdf as a non-directory, persistently denying initialization, and can manipulate shared cache entries.. Blast radius: other-users.

### 37. Unauthenticated requests can download and delete shared PDF files

medium · conditional · confidence high · second check: confirmed · `data/out.php:50` · unit review · F-e035c33e54

- **Holds if:** The script is reachable through a PHP-enabled web route, its relative ../tmp path contains other users' PDFs, and their basenames are known or guessable.
- Attacker: An unauthenticated remote web client controlling the filename and dest request parameters.
- Path: The attacker supplies filename at data/out.php:5 -&gt; file\_exists selects that basename under the shared temp directory at data/out.php:14 -&gt; fopen and fpassthru disclose it at data/out.php:50-51 -&gt; unlink deletes it at data/out.php:53. A successful request also reaches housekeeping that deletes other sufficiently old PDFs at data/out.php:59-63.
- Missing control: There is no authentication, per-file ownership or authorization check, or validation of an unguessable capability before reading and deleting the selected file; the slash check at data/out.php:7-9 only addresses path traversal.
- Impact: The attacker can obtain and destroy another user's generated PDF and can trigger deletion of other expired PDFs in the shared directory.
- Fix: Remove this legacy endpoint from web-accessible deployments, or authenticate each request and authorize the exact file before reading or deleting it; use generated unguessable identifiers and never let one requester trigger deletion of other users' documents.
- Second check: confirmed. The request-selected basename is checked only for slashes before the file is opened, returned, and unlinked. There is no authentication, ownership check, or unguessable capability validation. (`data/out.php:5-14; data/out.php:50-63`) Gain: The client can download and delete another user's PDF and trigger deletion of other expired PDFs.. Blast radius: other-users.

### 38. Temporary-file symlinks allow arbitrary local file disclosure

medium · conditional · confidence high · second check: confirmed · `data/out.php:50` · unit review · F-67b004f158

- **Holds if:** The script is PHP-web-accessible and another principal can create symlinks in its resolved ../tmp directory, as the default world-writable installation permits on supporting systems.
- Attacker: A local or co-tenant principal who can create a symlink in the shared temp directory and send a request containing its basename to the exposed script.
- Path: An attacker-created tmp/leak.pdf symlink to a web-process-readable target -&gt; filename=leak enters at data/out.php:5 -&gt; file\_exists follows the link at data/out.php:14 -&gt; fopen and fpassthru follow it again and return the target at data/out.php:50-51. The default install makes the temp directory world-writable at composer.json:68-70.
- Missing control: The code neither rejects symbolic links nor verifies that the resolved path is a regular file directly beneath the intended temp directory before following it.
- Impact: The attacker can read files outside the temp directory with the PHP process's privileges, potentially including application configuration and credentials, despite the PDF suffix and slash restrictions.
- Fix: Serve files only from a private directory not writable by other principals, reject symlinks, and verify the resolved regular-file path remains directly under the intended directory using open-safe handling that also prevents check/use replacement races.
- Second check: confirmed. Both file\_exists and fopen follow symbolic links, and the code performs no is\_link or resolved-path containment check. The PDF suffix and slash restrictions do not constrain the symlink target. (`data/out.php:5-14; data/out.php:50-53; composer.json:68-70`) Gain: The attacker can disclose arbitrary PHP-worker-readable files outside the temporary directory through a PDF-named symlink.. Blast radius: other-users.

### 39. Remote asset bodies are consumed without a size limit

medium · confidence high · second check: confirmed · `src/AssetFetcher.php:101` · unit review · F-96417a2e66

- Attacker: A malicious asset server, or a remote user who selects an asset URL whose response the server controls.
- Path: Attacker-selected asset URL at src/Tag/Img.php:28-30 -&gt; request at src/AssetFetcher.php:87 -&gt; attacker-controlled response body -&gt; unbounded getContents at src/AssetFetcher.php:101.
- Missing control: The fetcher imposes no maximum response byte count and reads the stream to EOF. The connection timeout does not bound the amount of body data accepted.
- Impact: A very large or non-terminating response can exhaust PHP memory or occupy workers until a timeout, degrading PDF service availability for other users.
- Fix: Apply configurable byte and total-time ceilings while consuming the response, abort on overflow, and ensure the HTTP transports enforce the same limits before buffering the body.
- Second check: confirmed. No response-byte limit is enforced before getContents\(\), and the default cURL client already buffers the entire body with CURLOPT\_RETURNTRANSFER. Its total execution timeout is disabled by default, while the socket client likewise reads until EOF. (`src/AssetFetcher.php:87-101; src/Http/CurlHttpClient.php:39-47; src/Http/CurlHttpClient.php:85-118; src/Http/SocketHttpClient.php:94-103; src/Config/ConfigVariables.php:515-516`) Gain: The server can force unbounded response buffering and worker occupation, affecting other PDF generation jobs.. Blast radius: other-users.

### 40. Variable-length barcode encoders allow disproportionate memory expansion

medium · confidence high · second check: confirmed · `src/Barcode/Code39.php:108` · unit review · F-8c78459724

- Attacker: An unauthenticated remote user who controls a barcode code attribute in HTML that an application passes to mPDF.
- Path: Remote code attribute -&gt; src/Tag/BarCode.php:36 decodes it without a length bound -&gt; src/Barcode.php:112 passes it to Code39 -&gt; src/Barcode/Code39.php:108-133 creates ten nested bcode arrays for every valid input byte.
- Missing control: No maximum code length is enforced before bar-array construction; Codabar.php:62-85, Code11.php:107-126, Code128.php:273-296, Code93.php:137-153, and I25.php:68-99 have the same unbounded per-character expansion, while Imb.php:88 also explodes an unbounded value into segments.
- Impact: Because a modest barcode value expands into many PHP arrays, an attacker can exhaust a PHP worker's memory with a comparatively small HTML input and disrupt PDF generation for other requests.
- Fix: Define conservative per-symbology input maxima and reject oversized values before extension encoding, segmenting, checksum work, or bar-array construction in each variable-length encoder.
- Second check: confirmed. The tag decodes CODE without a length bound and passes it to the selected encoder. Code39 creates ten nested bar entries per input byte, and the other listed variable-length encoders similarly construct unbounded per-character arrays. (`src/Tag/BarCode.php:36-49; src/Tag/BarCode.php:223-228; src/Barcode.php:111-139; src/Barcode/Code39.php:108-133`) Gain: Unbounded input expands into numerous nested PHP arrays per character, allowing disproportionate memory consumption and worker termination.. Blast radius: other-users.

### 41. EAN extension length is padded before validation

medium · confidence high · second check: confirmed · `src/Barcode/EanExt.php:40` · unit review · F-86c6a25509

- Attacker: A remote party whose barcode length an application forwards to the public EanExt constructor.
- Path: Attacker-controlled $length -&gt; src/Barcode/EanExt.php:22-24 forwards it to init\(\) -&gt; src/Barcode/EanExt.php:40 pads $code to that size -&gt; src/Barcode/EanExt.php:43-50 rejects lengths other than 2 or 5 only after the allocation.
- Missing control: The existing 2-or-5 length validation occurs after str\_pad\(\), leaving the padding allocation unbounded.
- Impact: A very large integer in a small request can make the PHP worker attempt a correspondingly large allocation and terminate on memory exhaustion, denying that worker to other requests.
- Fix: Move the $length == 2 \|\| $length == 5 validation ahead of str\_pad\(\) and throw BarcodeException for every other value.
- Second check: confirmed. str\_pad executes before the 2-or-5 validation, so the exception does not prevent the requested allocation. The fixed lengths in Barcode.php protect that facade but do not protect direct calls to the public constructor described by the finding. (`src/Barcode/EanExt.php:22-24; src/Barcode/EanExt.php:37-50; src/Barcode.php:44-48`) Gain: A short code paired with a huge length can trigger a correspondingly huge padding allocation before the invalid length is rejected.. Blast radius: other-users.

### 42. EAN/UPC length permits arbitrary padding and encoding work

medium · confidence high · second check: confirmed · `src/Barcode/EanUpc.php:52` · unit review · F-095ad1f540

- Attacker: A remote party whose barcode length an application forwards to the public EanUpc constructor.
- Path: Attacker-controlled $length -&gt; src/Barcode/EanUpc.php:22-24 forwards it to init\(\) -&gt; src/Barcode/EanUpc.php:49 derives $dataLength without validating the allowed symbologies -&gt; src/Barcode/EanUpc.php:52 pads to that size and src/Barcode/EanUpc.php:57-67 performs length-dependent checksum loops.
- Missing control: No check restricts $length to the supported values 6, 8, 12, or 13 before using it as an allocation and loop bound.
- Impact: A very large length value can force excessive memory allocation and CPU consumption, potentially terminating or stalling the PHP worker.
- Fix: Reject every length other than 6, 8, 12, or 13 with BarcodeException before calculating $dataLength or calling str\_pad\(\).
- Second check: confirmed. Only length 6 is normalized; every other value reaches $dataLength, str\_pad, and the checksum loops without an allowlist. The constants in the higher-level facade do not protect direct constructor calls. (`src/Barcode/EanUpc.php:45-67`) Gain: Arbitrary padding allocation and length-dependent CPU work capable of terminating or occupying a shared PHP worker.. Blast radius: other-users.

### 43. Barcode values expand into unbounded bar arrays

medium · confidence high · second check: confirmed · `src/Barcode/Postnet.php:92` · unit review · F-27bb6e57a6

- Attacker: A remote party whose HTML or barcode value an application passes to mPDF controls both the barcode code and its type.
- Path: Attacker-controlled barcode code -&gt; src/Tag/BarCode.php:36 and src/Tag/BarCode.php:218-227 -&gt; src/Barcode.php:27-29 and the constructor selections at src/Barcode.php:58-85 and src/Barcode.php:124-127 -&gt; unbounded loops at src/Barcode/Postnet.php:92-105 and src/Barcode/Rm4Scc.php:148-177, or sequence construction at src/Barcode/Msi.php:74-87 and src/Barcode/S25.php:61-75 followed by src/Barcode/AbstractBarcode.php:47-65. These paths allocate attacker-sized sequences and up to ten nested bar entries per input byte.
- Missing control: No maximum length is checked before checksum calculation, sequence construction, or bcode allocation; even the fixed postal-format lengths are not enforced, and the variable-length MSI and S25 encoders have no resource cap.
- Impact: A comparatively modest barcode attribute can create hundreds of thousands or millions of PHP arrays, exhausting worker memory or CPU and disrupting other jobs sharing the worker.
- Fix: Reject oversized values with BarcodeException before any checksum or bar-generation loop. Enforce the documented POSTNET, PLANET, and RM4SCC lengths and define safe resource maxima for KIX, MSI, and S25.
- Second check: confirmed. The tag and Barcode facade forward the code without a length limit, and Postnet directly performs nested per-character array allocation; MSI and S25 similarly construct unbounded sequences before array conversion. (`src/Barcode/Postnet.php:70-105; src/Barcode/Msi.php:73-87; src/Barcode/AbstractBarcode.php:47-65`) Gain: Attacker-sized sequences and up to ten nested bar-array entries per input character, enabling memory and CPU exhaustion in a shared worker.. Blast radius: other-users.

### 44. Cache permissions expose and permit replacement of private temporary data

medium · confidence high · second check: confirmed · `src/Cache.php:107` · unit review · F-cfdae863a3

- Attacker: A separate low-privilege local user on a shared host who can enumerate and modify entries in the cache directory.
- Path: Private inline SVG at src/Mpdf.php:27068-27072 -&gt; Cache::write at src/Cache.php:103-107 -&gt; file is changed to mode 0664; directory creation inherits and restores parent permissions at src/Cache.php:43-60, while the default installation makes tmp mode 0777 at composer.json:68-70 -&gt; local user reads or replaces cached entries.
- Missing control: Cache::write overwrites tempnam's restrictive mode with world-readable 0664, and directory creation can reproduce world-writable parent permissions instead of enforcing owner-only access.
- Impact: A local attacker can read cached document assets and, under the default shared permissions, replace cache entries, compromising the confidentiality and integrity of other users' PDF renders.
- Fix: Keep temporary files at mode 0600 and create cache directories at mode 0700, or use explicitly controlled group-only equivalents; do not override the umask to broaden access.
- Second check: confirmed. Cache::write explicitly replaces tempnam's restrictive mode with world-readable 0664. Directory creation inherits parent permissions, and the default installation makes the parent 0777, so the confidentiality boundary is absent in the documented default setup. (`src/Cache.php:43-60; src/Cache.php:103-110; composer.json:68-70`) Gain: Disclosure of private cached document assets; direct file modification is additionally possible for a local user sharing the file's group.. Blast radius: other-users.

### 45. Default cURL configuration has no total transfer deadline

medium · conditional · confidence high · second check: confirmed · `src/Config/ConfigVariables.php:516` · unit review · F-8f3284e20a

- **Holds if:** The deployment uses the default cURL client and has no outer execution deadline that terminates a slow response.
- Attacker: A remote HTML author controls an image or stylesheet URL and operates the HTTP server to which it points.
- Path: Attacker-controlled image URL -&gt; src/Tag/Img.php:28-30 and src/Tag/Img.php:276 -&gt; src/Image/ImageProcessor.php:188-190 -&gt; src/AssetFetcher.php:78-87 -&gt; src/Http/CurlHttpClient.php:43-46 and src/Http/CurlHttpClient.php:85. The default null at src/Config/ConfigVariables.php:516 prevents CURLOPT\_TIMEOUT from being set, so a peer can accept the connection and then stall or trickle the response indefinitely.
- Missing control: The default configuration limits only connection establishment and supplies no finite total execution timeout for the response transfer.
- Impact: A slow peer can occupy a PHP worker for an unbounded period; repeated renders can exhaust the worker pool and deny PDF generation to other users.
- Fix: Set curlExecutionTimeout to a finite default, independently of curlTimeout, so CurlHttpClient's existing CURLOPT\_TIMEOUT branch is enabled by default.
- Second check: confirmed. The default curlExecutionTimeout is null, and CURLOPT\_TIMEOUT is set only when that value is truthy; CURLOPT\_CONNECTTIMEOUT does not bound the subsequent response transfer. (`src/Config/ConfigVariables.php:515-516; src/Http/CurlHttpClient.php:43-46`) Gain: The peer can hold a connected PHP worker in a response transfer indefinitely, with repeated stalls exhausting the worker pool.. Blast radius: other-users.

### 46. Unterminated HTML comments trigger quadratic regex scanning

medium · confidence high · second check: confirmed · `src/Css/CommentParser.php:19` · unit review · F-6195773e70

- Attacker: A remote user whose HTML is passed to mPDF can supply many opening HTML-comment markers without a closing marker.
- Path: Attacker HTML -&gt; src/Css/CssParser.php:137-140 invokes comment removal before CSS parsing -&gt; src/Css/CommentParser.php:19 applies the lazy dot-star pattern to each opening marker; with no closing delimiter, each successive opening marker causes another scan of its remaining suffix, producing quadratic work.
- Missing control: The comment-removal operation has neither a linear-time parsing strategy nor an input-size/work bound to prevent repeated suffix rescanning.
- Impact: A crafted document can monopolize a PDF worker's CPU for disproportionate time, delaying other conversions and enabling application-level denial of service.
- Fix: Replace the lazy global regex with a linear-time comment scanner or a demonstrably linear tokenization approach, and reject documents exceeding an explicit CSS/HTML processing budget.
- Second check: confirmed. The unanchored lazy dot-star pattern can retry from successive opening markers and scan each remaining suffix, with no application-level linear parser or work budget. CSS parsing invokes it before AdjustHTML's later HTML-size validation. (`src/Css/CommentParser.php:15-20; src/Css/CssParser.php:137-140; src/Mpdf.php:13243`) Gain: Quadratic regex work from many opening markers without a closing delimiter can monopolize a conversion worker's CPU.. Blast radius: other-users.

### 47. Data URI images create unbounded persistent temporary files

medium · confidence high · second check: confirmed · `src/Css/CssLoader.php:178` · unit review · F-3593d8bc30

- Attacker: A remote user whose CSS is rendered can supply a large number of very small data URI images, including empty base64 payloads.
- Path: Attacker CSS -&gt; src/Css/CssParser.php:169 processes all data URIs -&gt; src/Css/CssLoader.php:172-179 decodes and writes one temporary file per match with no count or aggregate-byte limit -&gt; src/Cache.php:103-112 performs temporary-file creation, write, chmod, and rename for each item -&gt; src/Mpdf.php:9651-9658 and src/Cache.php:120-143 only clean old files during Output, leaving newly created files for the configured cleanup interval.
- Missing control: There is no per-document image-count or decoded-byte budget, aggregate temporary-storage quota, or guaranteed per-render cleanup on success and failure.
- Impact: A modest request can create thousands of files and associated filesystem metadata, while repeated requests can consume shared inodes, directory capacity, disk space, and file-processing CPU for at least the cleanup interval.
- Fix: Cap data URI count and total decoded bytes, enforce an aggregate temporary-storage budget, and clean all per-render temporary files in a finally block or equivalent guaranteed lifecycle.
- Second check: confirmed. Every regex match causes a separate Cache::write, including an empty payload, without a count or byte budget. Output cleanup removes only files older than the configured interval and does not guarantee cleanup after failures. (`src/Css/CssLoader.php:170-180; src/Cache.php:103-112; src/Cache.php:120-144`) Gain: Thousands of persistent temporary files and their metadata, plus file-processing CPU, can consume shared inodes and storage beyond the initiating request.. Blast radius: other-users.

### 48. External stylesheet loading permits blind SSRF

medium · confidence high · second check: confirmed · `src/Css/CssParser.php:151` · unit review · F-a5a89d1fd9

- Attacker: A remote user whose HTML is rendered by an application controls link stylesheet href values and imported stylesheet URLs.
- Path: Attacker href -&gt; src/Css/CssLoader.php:81-88 extracts the URL without a destination policy -&gt; src/Css/CssParser.php:145-151 resolves and loads it -&gt; src/Css/CssLoader.php:46-52 passes it to AssetFetcher -&gt; src/AssetFetcher.php:32-53 and src/Http/CurlHttpClient.php:37-85 issue the server-side request without rejecting loopback, link-local, or private-network destinations.
- Missing control: No hostname, resolved-address, port, or network-range policy is applied before the stylesheet request; the stream-wrapper whitelist only restricts schemes and does not prevent SSRF.
- Impact: The attacker can make the PDF server issue arbitrary HTTP GET requests to internal, loopback, or link-local services, including state-changing internal GET endpoints that are unreachable from the attacker's own network position.
- Fix: Apply a central destination policy before every stylesheet fetch, deny local/private/link-local addresses unless explicitly required, and revalidate DNS results and every redirect target.
- Second check: confirmed. The stylesheet path reaches AssetFetcher and CurlHttpClient without hostname, port, or resolved-address filtering. The stream-wrapper check restricts schemes only and does not prevent requests to internal HTTP destinations. (`src/Css/CssLoader.php:44-53; src/AssetFetcher.php:32-53; src/AssetFetcher.php:78-87`) Gain: Blind GET requests to loopback, link-local, private-network, or otherwise internal services, including reachable state-changing GET endpoints.. Blast radius: other-tenants.

### 49. Shadow parsing performs quadratic work on unbounded shadow lists

medium · confidence high · second check: confirmed · `src/Css/ShadowParser.php:70` · unit review · F-e07f7ba22f

- Attacker: A remote party controlling BOX-SHADOW or TEXT-SHADOW CSS values in content passed to mPDF.
- Path: BOX-SHADOW value -&gt; src/Mpdf.php:18373-18376 -&gt; src/CssManager.php:192-194 -&gt; src/Css/CssParser.php:356-358 -&gt; src/Css/ShadowParser.php:45-48,63-70; TEXT-SHADOW reaches the corresponding operations through src/Mpdf.php:18883-18886 and src/Css/ShadowParser.php:202-210. Each shadow is prepended with a full-array shift, and each recognized color function can trigger another full-string replacement.
- Missing control: There is no bound on the number of comma-separated shadows, while per-item array\_unshift and repeated whole-string str\_replace operations produce quadratic processing.
- Impact: A declaration containing many valid shadows can consume disproportionate CPU and delay or deny PDF-generation service to other requests.
- Fix: Cap the number of shadow definitions before parsing; also normalize colors in one pass and append shadows followed by one array\_reverse instead of using array\_unshift.
- Second check: confirmed. Both parsers prepend every valid shadow using array\_unshift, making successive insertions increasingly expensive, while normalizeShadowColors can repeatedly replace across the entire value. No shadow-count or work limit interrupts these operations. (`src/Css/ShadowParser.php:43-49; src/Css/ShadowParser.php:63-71; src/Css/ShadowParser.php:202-211`) Gain: Quadratic CPU consumption from large valid shadow lists can occupy a shared PDF-generation worker.. Blast radius: other-users.

### 50. Unescaped form action permits PDF syntax injection

medium · conditional · confidence high · second check: confirmed · `src/Form.php:1570` · unit review · F-964a20d205

- **Holds if:** The application renders attacker-influenced HTML with useActiveForms enabled; the repository default is false.
- Attacker: A remote party who controls an HTML form's action value rendered by mPDF and whose generated PDF is delivered to another user.
- Path: HTML action attribute -&gt; src/Tag/BlockTag.php:79-82 stores it verbatim -&gt; src/Form.php:525-530 selects it for a submit button -&gt; src/Form.php:1098-1101 stores it as URL -&gt; src/Form.php:1570 concatenates it unescaped into the PDF action dictionary.
- Missing control: The URL is manually enclosed in parentheses without PDF literal-string escaping or validation for closing parentheses, backslashes, or line breaks. The raw write also bypasses the encryption that the normal writer string method applies.
- Impact: A crafted action can terminate the URL string and inject additional action-dictionary entries, including attacker-chosen PDF or JavaScript actions, or corrupt the document delivered to a recipient.
- Fix: Emit the file entry with $this-&gt;writer-&gt;string\($form\['URL'\]\) instead of manually adding parentheses. Add regression coverage for parentheses, backslashes, line breaks, and encrypted output.
- Second check: confirmed. The action is manually enclosed in parentheses and written verbatim, unlike BaseWriter::string, which escapes PDF literal-string delimiters and applies encryption. The complete path from the ACTION attribute to this write contains no equivalent escaping or validation. (`src/Form.php:1570; src/Writer/BaseWriter.php:39-45; src/Config/ConfigVariables.php:398`) Gain: The party can break out of the URL literal, inject additional PDF action syntax, or corrupt the recipient's document beyond the intended form-action feature.. Blast radius: other-users.

### 51. Zero-length repeating gradients never terminate

medium · confidence high · second check: confirmed · `src/Gradient.php:580` · unit review · F-c1da2b5433

- Attacker: A remote user whose HTML/CSS is converted to PDF, controlling the color-stop offsets of a repeating gradient.
- Path: Attacker-controlled \`repeating-linear-gradient\(red 0%, blue 0%\)\` -&gt; mPDF parses the body background gradient at src/Mpdf.php:2282 and passes the result to \`Gradient\(\)\` at src/Mpdf.php:2284 -&gt; \`getStop\(\)\` preserves both zero offsets at src/Gradient.php:978-983 -&gt; the repetition loop at src/Gradient.php:572-593 continually appends stops without advancing the final offset.
- Missing control: The loop does not verify that a repetition has a strictly positive, finite offset span and has no repetition or stop-count bound. With zero offsets, \`$tmp &lt; 1\` remains true and \`$inside\` is never cleared.
- Impact: A tiny document causes an infinite loop with continuous array growth, occupying a PHP conversion worker until CPU or memory limits terminate it. Repeated submissions can exhaust a shared PDF-generation worker pool.
- Fix: Handle zero-span repeating gradients without entering the expansion loop, require a strictly positive finite offset advance, and impose a computed upper bound on repetitions and generated stops.
- Second check: confirmed. Zero offsets survive parsing, and the repeat loop adds the same zero offsets on every iteration. Consequently $tmp remains below 1 and $inside is never cleared, with no progress, repetition, or stop-count guard. (`src/Gradient.php:572-593; src/Gradient.php:978-983`) Gain: A zero-span repetition causes an infinite loop with continuous stop-array growth, occupying a worker until an external CPU or memory limit terminates it.. Blast radius: other-users.

### 52. Negative gradient angles cause unbounded normalization loops

medium · confidence high · second check: confirmed · `src/Gradient.php:715` · unit review · F-930983eaf4

- **Location check: soft.** identifier \`parseMozLinearGradient\` not near the cited line.
- Attacker: A remote user whose HTML/CSS is converted to PDF, controlling the numeric angle in a linear gradient.
- Path: Attacker-controlled \`linear-gradient\(-&lt;very-large-number&gt;deg, red, blue\)\` -&gt; mPDF calls \`parseMozGradient\(\)\` at src/Mpdf.php:2282 -&gt; \`parseMozLinearGradient\(\)\` accepts the arbitrary-length numeric angle and converts it to a number at src/Gradient.php:708-713 -&gt; the loop at src/Gradient.php:715-717 adds 360 once per iteration until the angle becomes nonnegative.
- Missing control: Angle normalization is proportional to the attacker-supplied magnitude and does not reject non-finite values. Huge finite negative angles require enormous iteration counts, while numeric overflow to negative infinity makes the exit condition unreachable.
- Impact: A very small style rule can monopolize a conversion worker's CPU, potentially indefinitely. Concurrent malicious documents can deny PDF generation to other users.
- Fix: Validate that the parsed angle is finite and normalize it in constant time with \`fmod\($angle, 360.0\)\`, adding 360 once when the remainder is negative; reject non-finite input.
- Second check: confirmed. The parser accepts an arbitrary-length decimal and converts it numerically without checking finiteness. A sufficiently large negative value becomes negative infinity, to which adding 360 makes no progress, while large finite negative values require attacker-selected iteration counts. (`src/Gradient.php:667-718; src/Gradient.php:999-1007; src/Mpdf.php:2280-2284`) Gain: A short angle value can force magnitude-proportional iterations or an infinite loop, monopolizing a conversion worker.. Blast radius: other-users.

### 53. Unbounded cURL downloads permit worker exhaustion

medium · confidence high · second check: confirmed · `src/Http/CurlHttpClient.php:85` · unit review · F-44e2320331

- Attacker: A remote party controlling an asset URL, or the server answering that URL, can control the response size and the rate at which response bytes arrive.
- Path: Attacker-controlled asset URL -&gt; src/AssetFetcher.php:87 -&gt; src/Http/CurlHttpClient.php:42 enables complete in-memory transfer -&gt; src/Http/CurlHttpClient.php:43-46 sets only a connection timeout by default and no total transfer deadline -&gt; src/Http/CurlHttpClient.php:85 executes and buffers the entire response -&gt; src/Http/CurlHttpClient.php:118 wraps the buffered data.
- Missing control: There is no response-byte ceiling, and the optional total execution timeout is unset under the default configuration at src/Config/ConfigVariables.php:516. A connection timeout alone does not bound a peer that continuously trickles data.
- Impact: A large response can exhaust the PHP worker's memory, while an indefinitely slow response can retain the worker and its outbound connection, reducing service availability.
- Fix: Use a write callback that aborts after a configured byte limit and enforce a finite total transfer deadline by default, optionally adding low-speed time and rate limits.
- Second check: confirmed. CURLOPT\_RETURNTRANSFER buffers the complete response, while only the connection timeout is always configured. The total timeout is optional and disabled by default, and neither cURL nor AssetFetcher imposes a response-byte ceiling. (`src/Http/CurlHttpClient.php:39-46,85,114-118; src/Config/ConfigVariables.php:511-519; src/AssetFetcher.php:78-102`) Gain: The peer can exhaust worker memory with an oversized body or retain the worker and connection with an unbounded slow transfer.. Blast radius: other-users.

### 54. Unbounded socket responses permit worker exhaustion

medium · confidence high · second check: confirmed · `src/Http/SocketHttpClient.php:96` · unit review · F-0b683be9aa

- Attacker: A remote party controlling an asset URL, or the server answering that URL, can keep the response open and choose how many headers and body bytes it sends.
- Path: Attacker-controlled asset URL -&gt; src/AssetFetcher.php:87 -&gt; src/Http/SocketHttpClient.php:34,57 applies the one-second timeout only while connecting -&gt; src/Http/SocketHttpClient.php:69,82 reads status and headers without a total deadline -&gt; src/Http/SocketHttpClient.php:94-99 appends the entire response body to a string until EOF.
- Missing control: No read deadline, total transfer deadline, header limit, or response-byte limit bounds work after the connection succeeds.
- Impact: A peer can drip data to hold a rendering worker occupied or return an oversized response that exhausts its memory, degrading availability.
- Fix: Set stream read timeouts, enforce a total elapsed-time deadline, cap header and body sizes, and abort and close the socket whenever a limit is reached.
- Second check: confirmed. The one-second value is passed only to fsockopen for connection establishment. Header and body reads subsequently continue until EOF with no repository-enforced total deadline, aggregate header limit, or response-byte limit, so any per-read runtime timeout does not stop a peer that periodically supplies bytes. (`src/Http/SocketHttpClient.php:34,57-69,82-99; src/ServiceFactory.php:80-86; src/AssetFetcher.php:78-102`) Gain: A dripping or oversized response can retain a rendering worker, grow its buffered body without limit, and reduce service availability.. Blast radius: other-users.

### 55. BMP dimensions drive unbounded pixel reconstruction

medium · confidence high · second check: confirmed · `src/Image/Bmp.php:83` · unit review · F-760cd26326

- Attacker: A remote party supplies BMP bytes, including the width and height headers, through an image that an application passes to mPDF.
- Path: BMP bytes -&gt; width and height read without validation at src/Image/Bmp.php:25-30 -&gt; pixel data selected at src/Image/Bmp.php:63-72 -&gt; attacker-sized nested loops and output concatenation at src/Image/Bmp.php:83-95, src/Image/Bmp.php:102-123, and src/Image/Bmp.php:131-146.
- Missing control: There is no positive-dimension, maximum-pixel, decoded-byte, or available-pixel-data check before reconstructing the declared image.
- Impact: A very small BMP header declaring enormous dimensions can consume excessive CPU and memory and terminate or stall PDF generation.
- Fix: Validate dimensions and their multiplication against a configurable pixel and decoded-byte budget, and verify that sufficient source pixels exist before entering the reconstruction loops.
- Second check: confirmed. Width and height are read directly from the header, and supported bit-depth branches use them as nested loop bounds without validating positivity, total pixels, decoded size, or available source bytes. The 24-bit and other branches continue indexing the truncated pixel string while appending output. (`src/Image/ImageProcessor.php:188-245,1421-1438; src/Image/ImageTypeGuesser.php:43-45; src/Image/Bmp.php:20-33,63-95,99-147`) Gain: A tiny truncated BMP can declare huge positive dimensions and drive enormous nested reconstruction loops and output allocation without supplying corresponding pixels.. Blast radius: other-users.

### 56. PNG ICC profiles are decompressed without an output limit

medium · confidence high · second check: confirmed · `src/Image/ImageProcessor.php:1166` · unit review · F-9d055ca79b

- Attacker: A remote party supplies a PNG containing a small, highly compressible iCCP payload that expands to a very large profile.
- Path: PNG bytes -&gt; native chunk parser at src/Image/ImageProcessor.php:1134-1165 -&gt; unbounded gzuncompress\(\) at src/Image/ImageProcessor.php:1166 -&gt; expanded profile retained and placed in image metadata at src/Image/ImageProcessor.php:1205-1216.
- Missing control: The iCCP decompression calls omit gzuncompress\(\)'s maximum-output argument and do not impose an ICC profile size limit.
- Impact: A compressed PNG profile can exhaust the PHP process's memory before later image-data validation, denying service to the current worker.
- Fix: Pass a conservative maximum decompressed profile size to gzuncompress\(\), reject oversized or failed profiles, and apply the same limit at src/Image/ImageProcessor.php:1063.
- Second check: confirmed. Both iCCP parsing paths invoke gzuncompress\(\) without its maximum-output argument. Profile signature and colorspace checks occur only after decompression, and the native path retains the expanded profile in image metadata without a size limit. (`src/Image/ImageProcessor.php:1054-1076,1134-1181,1205-1216`) Gain: A highly compressible profile can expand until the PHP worker exhausts memory before subsequent image validation completes.. Blast radius: other-users.

### 57. Predictable temporary image names permit symlink file clobbering

medium · conditional · confidence high · second check: confirmed · `src/Image/ImageProcessor.php:1327` · unit review · F-bcaa7f378d

- **Holds if:** The configured mPDF temporary directory is writable by a local principal with fewer privileges than the mPDF process.
- Attacker: A less-privileged local user can write the shared mPDF temporary directory and choose or learn an image's file key, then pre-create candidate temporary paths as symlinks.
- Path: Known file key -&gt; only 10,000 possible names from md5\($file\) and random\_int\(1, 10000\) at src/Image/ImageProcessor.php:1327 -&gt; imagepng\(\) follows a pre-created symlink at src/Image/ImageProcessor.php:1333 -&gt; the target is overwritten before the symlink is removed at src/Image/ImageProcessor.php:1347.
- Missing control: Temporary paths are neither atomically reserved nor protected against symlink following, and most image conversion paths use only about 13 bits of filename entropy.
- Impact: The attacker can clobber files writable by the mPDF process with generated image bytes, destroying another principal's data or configuration.
- Fix: Use a private 0700 temporary directory and atomically created, unpredictable temporary files opened exclusively, then write through safe handles; replace the analogous weak names at lines 646, 991, 1247-1248, 1272-1273, and 1478.
- Second check: confirmed. Under the stated shared-directory condition, tempFilename\(\) merely constructs a path, and GIF conversion combines a known MD5 prefix with only 10,000 random suffixes before imagepng\(\) writes it. There is no exclusive atomic creation or symlink check, and the later unlink removes the symlink only after the target write; the Composer install script can make the default tmp directory world-writable. (`src/Image/ImageProcessor.php:1321-1347; src/Cache.php:88-90,135-138; src/ServiceFactory.php:73-76; src/Config/ConfigVariables.php:455; composer.json:67-70`) Gain: The user can redirect a generated PNG write through a pre-created symlink and clobber another process-writable file outside the temporary directory.. Blast radius: other-users.

### 58. GD conversion branch inflates PNG ICC profiles without a decoded-size limit

medium · conditional · confidence high · second check: confirmed · `src/Image/ImageProcessor.php:1063` · variant search · X-63d613f0d5

- **Holds if:** The deployment has GD PNG support and GD accepts the indexed PNG, selecting the conversion branch at src/Image/ImageProcessor.php:885-895.
- Attacker: A remote party whose indexed PNG is embedded as a data URI in HTML passed to mPDF controls the compressed iCCP profile bytes.
- Path: PNG data URI -&gt; src/Image/ImageProcessor.php:145-148 decodes attacker-controlled bytes -&gt; src/Image/ImageProcessor.php:235-237 enters processPng\(\) -&gt; src/Image/ImageProcessor.php:773-795 marks an indexed PNG containing iCCP for conversion -&gt; src/Image/ImageProcessor.php:885-895 enters the GD conversion branch -&gt; src/Image/ImageProcessor.php:1057-1063 extracts the compressed profile and calls gzuncompress\(\) without maximum\_length.
- Missing control: No decoded-byte ceiling is supplied to gzuncompress\(\), and the ICC signature and color-field checks occur only after the entire profile has been inflated.
- Impact: A compact, high-ratio iCCP stream can allocate an attacker-sized string and exhaust the PHP worker's memory, denying PDF rendering service.
- Fix: Pass a conservative configured ICC-profile byte ceiling as gzuncompress\(\)'s maximum\_length and reject failed or over-limit profiles before inspecting them.
- Second check: confirmed. An indexed PNG containing iCCP is marked for GD conversion, and the original iCCP bytes are then passed to gzuncompress\(\) without maximum\_length. The ICC signature and color-field checks run only after the complete profile has been inflated, with no decoded-size ceiling on this path. (`src/Image/ImageProcessor.php:793-795,885-895,1057-1075`) Gain: A compact PNG can force allocation of an attacker-amplified ICC profile string, potentially exhausting memory and terminating a PHP rendering worker.. Blast radius: other-users.

### 59. WMF point counts cause disproportionate loops over missing coordinates

medium · confidence high · second check: confirmed · `src/Image/Wmf.php:173` · unit review · F-d408b65840

- Attacker: A remote party supplies WMF records whose polygon or poly-polygon counts disagree with the truncated record contents.
- Path: WMF bytes -&gt; record size and parameters read at src/Image/Wmf.php:56-64 -&gt; attacker-controlled numpoints read at src/Image/Wmf.php:171-172 -&gt; up to 32,767 iterations and missing-coordinate accesses at src/Image/Wmf.php:173-181; PolyPolygon repeats the pattern at src/Image/Wmf.php:208-223.
- Missing control: The parser never checks point and polygon counts against the number of coordinates actually present in the declared record.
- Impact: An eight-byte polygon record can trigger tens of thousands of iterations and warnings, and repeating such records in a small file can consume substantial CPU and log or memory resources.
- Fix: Validate each record's exact length and reject counts exceeding the available coordinate pairs before unpacking or entering either drawing loop.
- Second check: confirmed. The parser independently trusts the signed point count and iterates over it without checking that the unpacked record contains the referenced coordinates. PolyPolygon repeats the same unchecked pattern for attacker-controlled polygon and point counts. (`src/Image/Wmf.php:55-65,169-181,207-223; src/Image/ImageProcessor.php:211-216,1441-1459`) Gain: Each short malformed polygon record can trigger up to 32,767 iterations and warnings, and repeated records amplify CPU and logging or memory consumption.. Blast radius: other-users.

### 60. Angle normalization can enter an infinite loop

medium · confidence high · second check: confirmed · `src/Mpdf.php:27008` · unit review · F-62a1349b34

- Attacker: A remote party whose CSS transform or angle string is passed by an application to mPDF.
- Path: Attacker-controlled angle -&gt; image transform parsing at src/Mpdf.php:7280 and conversion at src/Mpdf.php:7329, or direct ConvertAngle\(\) input at src/Mpdf.php:26994 -&gt; numeric conversion at src/Mpdf.php:26996-27005 -&gt; repeated subtraction or addition at src/Mpdf.php:27008-27014. HTML image transforms reach this parser through src/Tag/Img.php:406-410.
- Missing control: The angle is not checked for finiteness or bounded before iterative normalization. A sufficiently long decimal becomes INF, and subtracting 360 from INF leaves INF forever; large finite values also require attacker-selected numbers of iterations.
- Impact: A small angle string can occupy a PHP worker indefinitely until an external execution limit intervenes. Repeated rendering requests can exhaust a shared worker pool and deny PDF generation to other users.
- Fix: Reject non-finite converted angles and replace both normalization loops with constant-time fmod-based arithmetic, preserving the existing negative-angle behavior.
- Second check: confirmed. ConvertAngle\(\) accepts arbitrary-length decimals and normalizes them by repeatedly adding or subtracting 360 without a finiteness check. Positive or negative infinity compares into the corresponding loop and is unchanged by that arithmetic, and HTML image transforms reach this function. (`src/Mpdf.php:7275-7285,7314-7330,26994-27026; src/Tag/Img.php:399-410`) Gain: A short overflowing angle can trap a worker in an infinite loop, while a large finite angle causes attacker-selected iteration counts.. Blast radius: other-users.

### 61. Backward rescanning of digit runs makes bidiSort quadratic

medium · confidence high · second check: confirmed · `src/Otl.php:4743` · unit review · F-63f9ab8e47

- Attacker: A remote user who controls text or HTML that an application converts to PDF; a long digit run followed by an RTL character reaches the vulnerable path.
- Path: Remote document text -&gt; src/Mpdf.php:25464-25467 enables bidirectional processing on an RTL character -&gt; src/Mpdf.php:25541-25551 builds character data and calls bidiSort\(\) -&gt; src/Otl.php:4740-4752 scans backward from every European number to the start of its level run when no strong character precedes it.
- Missing control: W2 does not retain the last strong character while iterating and has no work bound, so an n-digit prefix performs quadratic character inspections.
- Impact: A small crafted document can monopolize a PHP worker with CPU work, causing PDF-generation timeouts and degrading a shared conversion service.
- Fix: Resolve W2 in the forward pass by carrying the last strong type for the current level run, as bidiPrepare\(\) already does at src/Otl.php:5290-5307, instead of scanning backward for each number.
- Second check: confirmed. For every European number, W2 scans backward from levcount to zero until it finds AL, L, or R. A run consisting only of digits provides no stopping character, so successive digits rescan increasingly long prefixes; magic\_reverse\_dir\(\) supplies attacker text to this path once bidirectional processing is triggered. (`src/Otl.php:4589-4615,4737-4759; src/Mpdf.php:25516-25552`) Gain: An n-digit level run without a preceding strong character causes quadratic backward inspections and can stall a conversion worker.. Blast radius: other-users.

### 62. Attacker-created isolates trigger repeated whole-paragraph scans

medium · confidence high · second check: confirmed · `src/Otl.php:5223` · unit review · F-5aa7cdbe73

- Attacker: A remote user who controls text in an RTL or bidirectional paragraph and supplies many Unicode LRI, RLI, or FSI isolate controls.
- Path: Remote document text -&gt; src/Mpdf.php:16007-16016 builds character data -&gt; src/Mpdf.php:16024-16028 calls bidiPrepare\(\) -&gt; src/Otl.php:5070-5071 and src/Otl.php:5136-5139 assign a new isolate ID and increment $dictr for each control -&gt; src/Otl.php:5223-5260 rescans every chunk and character for every isolate ID, with further equivalent passes beginning at src/Otl.php:5268, src/Otl.php:5290, and src/Otl.php:5451.
- Missing control: Each attacker-created isolate causes multiple full-paragraph passes; there is no per-isolate character index or bound that keeps total processing linear.
- Impact: A compact document containing thousands of isolate controls causes quadratic CPU consumption and can stall PDF workers or make conversion requests time out.
- Fix: Index characters by isolate ID once and process each isolating run directly instead of rescanning the paragraph for every $ir; also validate the computed isolate embedding level before pushing it at src/Otl.php:5136.
- Second check: confirmed. Every isolate increments dictr and assigns a new isolate ID. X10, W1, W2, N1, and additional rules then iterate from zero through dictr while scanning every chunk and character, producing repeated whole-paragraph passes proportional to the attacker-created isolate count. (`src/Otl.php:4988-5014,5070-5139,5216-5261,5268-5310,5325-5365,5427-5513; src/Mpdf.php:16005-16029`) Gain: Many compact isolate controls create quadratic or worse CPU work and can monopolize shared PDF-generation workers.. Blast radius: other-users.

### 63. Font-controlled ranges allow massive CPU and memory amplification

medium · confidence high · second check: confirmed · `src/OtlDump.php:825` · unit review · F-2a155d98bb

- Attacker: A remote party who supplies a TTF that a host application passes to the public OtlDump::getMetrics\(\) API controls CMAP, GDEF, class, and coverage count/range fields.
- Path: Untrusted TTF -&gt; getMetrics\(\) opens it and calls extractInfo\(\) \(src/OtlDump.php:171-223\) -&gt; format-12 CMAP fields are read at src/OtlDump.php:813-816 -&gt; the nested loop at src/OtlDump.php:825-833 expands the declared range; OTL class definitions reach the analogous expansion at src/OtlDump.php:1156-1163.
- Missing control: The CMAP $limit computed at src/OtlDump.php:806 is never enforced, and no Unicode, ordering, or cumulative-work check precedes the loop. The class, coverage, and CMAP-4 expansions at src/OtlDump.php:2964, src/OtlDump.php:3004, and src/OtlDump.php:4219 likewise trust font-declared ranges.
- Impact: One group spanning 0 through 0xFFFFFFFF forces about 4.3 billion iterations while retaining mappings only below U+30000; repeated class ranges can also grow arrays until memory exhaustion, tying up or terminating a PHP worker.
- Fix: Validate that every count and record fits its declaring table and file, enforce start &lt;= end plus Unicode/glyph and non-overlap constraints, and add a cumulative expansion budget before each CMAP, class, and coverage loop.
- Second check: confirmed. The format-12 loop never enforces the computed table limit or a Unicode bound, and the class and coverage loops likewise expand declared ranges without cumulative-work checks. Although the repository caller is a diagnostic utility, OtlDump itself remains autoloadable source under src rather than an export-ignored test or utility. (`src/OtlDump.php:806-833; src/OtlDump.php:1156-1163; src/OtlDump.php:2943-2972; composer.json:49-55; .gitattributes:1-4`) Gain: Font-declared ranges can force billions of iterations or large arrays, exhausting CPU or memory in a PHP worker.. Blast radius: other-users.

### 64. Cyclic contextual lookups cause unbounded recursion

medium · confidence high · second check: confirmed · `src/OtlDump.php:2198` · unit review · F-8fc73cbf35

- Attacker: A remote party supplying a TTF controls GSUB/GPOS LookupListIndex values when the host enables OTL and selects the malicious script/language.
- Path: Malicious GSUB -&gt; getMetrics\(\)/extractInfo\(\) \(src/OtlDump.php:171-223, src/OtlDump.php:878-881\) -&gt; SubstLookupRecord indexes are read at src/OtlDump.php:1550-1552 -&gt; \_getGSUBarray\(\) is entered at src/OtlDump.php:1964 -&gt; a record pointing to its containing lookup recurses at src/OtlDump.php:2198; GPOS chained contexts repeat the pattern at src/OtlDump.php:3900.
- Missing control: Neither recursive renderer tracks active lookup indexes nor imposes a depth limit; nested GSUB calls keep $level at 2, so that argument does not stop cycles.
- Impact: A self-reference or short cycle recurses without further file I/O until stack or memory limits terminate the worker, denying PDF-generation service.
- Fix: Reject lookups already on the active recursion stack and enforce a small maximum nesting depth before the recursive calls at lines 2198 and 3900.
- Second check: confirmed. The recursive GSUB and GPOS calls always pass the literal level 2, and neither renderer tracks active lookup indexes or imposes a depth limit. A contextual record that references its containing lookup therefore recurses without a terminating condition. (`src/OtlDump.php:1975-1984; src/OtlDump.php:2169-2198; src/OtlDump.php:3221-3231; src/OtlDump.php:3861-3900`) Gain: A lookup cycle causes unbounded recursion and terminates or monopolizes the PDF-generation worker.. Blast radius: other-users.

### 65. Quadratic suffix copying in syllable segmentation

medium · confidence high · second check: confirmed · `src/Shaper/Indic.php:220` · unit review · F-d8f66a8981

- Attacker: A remote party whose text is passed to mPDF controls a long same-script run, including characters that do not form a cluster.
- Path: Repeated U+0964 in an OTL-enabled Devanagari run -&gt; src/Otl.php:167-227 builds one unbounded chunk and src/Otl.php:600 calls set\_syllables\(\) -&gt; src/Shaper/Indic.php:214-257 advances one character for each non-cluster character -&gt; src/Shaper/Indic.php:220,227,238,244 creates full remaining suffixes for the regexes on every iteration. The same pattern occurs at src/Shaper/Indic.php:277,282; src/Shaper/Indic.php:309,313,317; src/Shaper/Myanmar.php:274,278; and src/Shaper/Sea.php:182,186.
- Missing control: The segmentation loops have no input or chunk-size bound and copy the remaining suffix on every iteration instead of matching at an offset into the original string.
- Impact: An input of n non-cluster characters causes O\(n²\) bytes to be copied, allowing crafted text to consume disproportionate CPU and memory bandwidth and tie up PHP workers.
- Fix: Use offset-anchored preg\_match\(\) calls over the original string in all five segmentation loops rather than substr\(\), and enforce a reasonable text or chunk-size limit.
- Second check: confirmed. When the cluster grammars do not consume input, the default one-character syllable advances ptr by one, while every iteration constructs fresh remaining-string suffixes for the regexes. The OTL script chunks and segmentation loops impose no input-length or work bound. (`src/Shaper/Indic.php:208-262; src/Shaper/Myanmar.php:262-293; src/Shaper/Sea.php:171-200; src/Otl.php:225-227; src/Otl.php:588-605`) Gain: A crafted run causes quadratic suffix copying, consuming disproportionate CPU and memory bandwidth and tying up shared workers.. Blast radius: other-users.

### 66. Unbounded syllables reach quadratic bubble sorts

medium · confidence high · second check: confirmed · `src/Shaper/Indic.php:1934` · unit review · F-b17eabecf7

- Attacker: A remote party whose text is rendered by mPDF controls a long consonant-and-mark sequence that the script grammar accepts as one syllable.
- Path: A long Devanagari consonant/halant chain -&gt; src/Otl.php:600 invokes the unbounded grammar at src/Shaper/Indic.php:220 -&gt; src/Otl.php:631 calls initial\_reordering\(\) -&gt; src/Shaper/Indic.php:762 calls bubble\_sort\(\) on the whole cluster -&gt; src/Shaper/Indic.php:1933-1942 performs k\(k-1\)/2 comparisons even when already sorted. Equivalent unbounded grammars and quadratic sorts are at src/Shaper/Myanmar.php:274,526-542 and src/Shaper/Sea.php:182,380-396.
- Missing control: There is no syllable-length or work limit, and each shaper reorders an attacker-sized cluster with a quadratic bubble sort.
- Impact: A comparatively small crafted text run can cause millions or billions of PHP-level comparisons, monopolizing a worker and degrading shared PDF-generation availability.
- Fix: Replace each bubble sort with a stable linear-time counting sort keyed by the fixed position range, and reject or safely split abnormally large syllables.
- Second check: confirmed. The grammars permit an unbounded consonant-and-halant chain within one syllable, which initial reordering passes to bubble\_sort in full. The sort performs the complete k\(k-1\)/2 comparison loop even when no swaps are needed. (`src/Shaper/Indic.php:220-224; src/Shaper/Indic.php:345-358; src/Shaper/Indic.php:761-762; src/Shaper/Indic.php:1928-1943; src/Otl.php:600-631`) Gain: One accepted syllable drives triangular-time bubble sorting, allowing a comparatively compact input to monopolize a PHP worker.. Blast radius: other-users.

### 67. TTC font count controls an unbounded loading loop

medium · confidence high · second check: confirmed · `src/TTFontFile.php:285` · unit review · F-44a65aed53

- Attacker: A remote party supplying a TrueType Collection controls its 32-bit numTTCFonts field when an application selects a collection member.
- Path: The TTC header supplies numTTCFonts at src/TTFontFile.php:284 -&gt; getMetrics\(\) performs that many reads and nested-array appends at src/TTFontFile.php:285-287 before validating the selected offset at src/TTFontFile.php:288. The same pattern appears in getCTG\(\), getTTCFonts\(\), makeSubset\(\), makeSubsetSIP\(\), and repackageTTF\(\).
- Missing control: The collection count is not checked against the remaining file length or a practical collection-size limit, and truncated offset data is not rejected before entering the loop.
- Impact: A declared count approaching 2^32-1 drives excessive reads, warnings, and array growth, exhausting worker CPU or memory. Nested PHP arrays also amplify the memory consumed relative to attacker-supplied offset bytes.
- Fix: Before iterating, require a nonzero count no greater than the remaining file bytes divided by four, enforce a small practical maximum, and validate that TTCfontID identifies an existing member. Reuse one validated TTC-header parser across all entry points.
- Second check: confirmed. Every listed TTC path iterates numTTCFonts without checking the remaining file length or imposing a practical collection limit. The primitive read\_ulong also performs no EOF rejection, so truncation does not guard the loop. (`src/TTFontFile.php:279-289; src/TTFontFile.php:453-460; src/TTFontFile.php:574-584; src/TTFontFile.php:665-668; src/TTFontFile.php:3482-3492`) Gain: A tiny declared 32-bit count causes excessive reads, warnings, and nested-array growth before the selected offset is used.. Blast radius: other-users.

### 68. Font names permit PDF syntax injection

medium · confidence high · second check: confirmed · `src/TTFontFile.php:773` · unit review · F-8d5fa0a27c

- Attacker: A remote party supplying a font controls its naming-table records and therefore the font name embedded into PDFs generated for other users.
- Path: Crafted name-record bytes are decoded at src/TTFontFile.php:687-720 -&gt; raw names are assigned to fullName at src/TTFontFile.php:773-785 despite incomplete validation at src/TTFontFile.php:745-760 -&gt; MetricsGenerator only removes spaces and parentheses at src/Fonts/MetricsGenerator.php:26 and src/Fonts/MetricsGenerator.php:93-95 -&gt; FontWriter concatenates the name directly after /BaseFont and /FontName at src/Writer/FontWriter.php:303, src/Writer/FontWriter.php:315, and src/Writer/FontWriter.php:372.
- Missing control: The validation does not reject ASCII control characters or all PDF whitespace, and fallback/fullName assignments are not revalidated against even the existing delimiter checks. No safe PDF-name representation is enforced before the untrusted name leaves this parser.
- Impact: A crafted font can inject line breaks, delimiters, comments, or additional PDF syntax into the generated document. This lets the attacker alter dictionary entries or objects in PDFs delivered to another principal, including adding active-content actions where a viewer supports them.
- Fix: Validate every candidate and the final fullName against a strict PDF-name-safe character set, including rejection of control bytes, whitespace, delimiters, percent signs, and number signs. Reject invalid fallbacks rather than retaining their raw text.
- Second check: confirmed. The parser accepts control characters and some PDF whitespace, and its fallback and fullName assignments are not revalidated. MetricsGenerator removes only spaces and parentheses before FontWriter concatenates the result directly after BaseFont and FontName without PDF-name escaping. (`src/TTFontFile.php:687-720; src/TTFontFile.php:745-760; src/TTFontFile.php:773-785; src/Fonts/MetricsGenerator.php:93-95; src/Writer/FontWriter.php:303-315; src/Writer/FontWriter.php:369-372`) Gain: Raw name bytes can break PDF name tokens and inject additional syntax into font objects delivered to another user.. Blast radius: other-users.

### 69. Unchecked cmap glyph IDs drive huge string offsets

medium · confidence high · second check: confirmed · `src/TTFontFile.php:1148` · unit review · F-05ac874537

- Attacker: A remote party supplying a font controls startGlyphCode in a format-12 cmap group when the application enables OpenType layout processing.
- Path: numGlyphs is read at src/TTFontFile.php:1009 but startGlyphCode is accepted independently at src/TTFontFile.php:1072 -&gt; it becomes a glyphToChar key at src/TTFontFile.php:1081-1087 -&gt; useOTL processing iterates that key at src/TTFontFile.php:1143-1145 -&gt; gid multiplied by three is used as a string offset at src/TTFontFile.php:1148-1150.
- Missing control: Neither startGlyphCode nor startGlyphCode plus the range length is checked against numGlyphs, and the later string writes do not verify that gid fits the allocated glyphIDtoUni map.
- Impact: With useOTL and a minimally valid GDEF table, a glyph ID near 0xffffffff produces a string offset near 12.8 billion. PHP consequently attempts an enormous string extension or terminates on the invalid offset, causing memory exhaustion or a fatal worker error.
- Fix: Validate every mapped glyph ID against numGlyphs before adding it to glyphToChar, including overflow-safe validation of the entire group. Also reject out-of-range gid values before indexing glyphIDtoUni.
- Second check: confirmed. The 32-bit startGlyphCode is accepted independently of the 16-bit numGlyphs and becomes a glyphToChar key. OTL processing then writes at gid multiplied by three in the fixed-size glyphIDtoUni string without checking that the offset belongs to the allocated map. (`src/TTFontFile.php:1009; src/TTFontFile.php:1065-1088; src/TTFontFile.php:1138-1150; src/TTFontFile.php:1230-1259`) Gain: An out-of-range glyph ID produces a multi-gigabyte string offset, causing enormous allocation attempts or a fatal worker error.. Blast radius: other-users.

### 70. Cyclic composite glyphs cause uncontrolled recursion

medium · confidence high · second check: confirmed · `src/TTFontFile.php:4505` · unit review · F-49ffc5001d

- Attacker: A remote party supplying a font controls composite-glyph component references and can make a glyph reference itself or form a multi-glyph cycle.
- Path: makeSubset\(\) invokes getGlyphs\(\) for selected glyphs at src/TTFontFile.php:3598-3601 -&gt; a composite glyph supplies the next glyphIdx at src/TTFontFile.php:4497-4499 -&gt; getGlyphs\(\) recursively follows it at src/TTFontFile.php:4505 without checking whether that glyph is already being processed.
- Missing control: There is no active-recursion set, completed-visit check, or maximum component depth. Adding a glyph to glyphSet at src/TTFontFile.php:4500-4503 does not guard the unconditional recursive call.
- Impact: A self-referencing or cyclic composite glyph recurses until stack or memory exhaustion, terminating the PHP worker and allowing repeated low-cost requests to disrupt shared PDF generation.
- Fix: Track visited and actively expanding glyph IDs, reject cycles and out-of-range component IDs, and enforce a conservative component-depth limit. Apply the same cycle protection to getGlyphData\(\) at src/TTFontFile.php:4465-4479.
- Second check: confirmed. Insertion into glyphSet does not guard the recursive call: an already-present component, including the current glyph itself, is still passed unconditionally to getGlyphs. There is no active-recursion set or maximum component depth. (`src/TTFontFile.php:3598-3601; src/TTFontFile.php:4482-4506; src/Writer/FontWriter.php:283-290`) Gain: A self-reference or short component cycle recurses until stack or memory exhaustion, terminating the rendering worker.. Blast radius: other-users.

### 71. TOC entry text is reparsed as HTML, enabling asset-fetch injection

medium · confidence high · second check: confirmed · `src/TableOfContents.php:470` · unit review · F-a24a3cbde5

- Attacker: A remote user whose text an application places in a TOC entry's content attribute, while the application controls the surrounding document and TOC configuration.
- Path: Entity-encoded TOC-entry content -&gt; src/Tag/TocEntry.php:14 decodes it -&gt; src/Mpdf.php:23561 stores it unchanged -&gt; src/TableOfContents.php:470 concatenates it into HTML -&gt; src/TableOfContents.php:491 reparses it with WriteHTML\(\) -&gt; an injected image reaches src/Tag/Img.php:276 and src/Image/ImageProcessor.php:190 -&gt; src/AssetFetcher.php:51-53 fetches the chosen local or remote resource.
- Missing control: No HTML text-context escaping or sanitization is applied to $t\['t'\] before it is reparsed. The supported-tag filter at src/Mpdf.php:13437 does not provide that protection because it permits resource-loading tags such as &lt;img&gt;.
- Impact: A text-only TOC value can become server-side requests to attacker-selected internal or remote URLs. Readable local or remote image content can also be embedded in the generated PDF returned to the attacker.
- Fix: Escape $t\['t'\] with htmlspecialchars\(..., ENT\_QUOTES, 'UTF-8'\) when constructing the span. If formatted TOC entries are required, instead sanitize with an allowlist that excludes resource-loading tags and dangerous attributes.
- Second check: confirmed. TocEntry decodes entities, after which TableOfContents concatenates the value into HTML and reparses it without text-context escaping. IMG is an enabled tag, and AssetFetcher restricts stream wrappers but does not restrict destination hosts, addresses, or local paths. (`src/Tag/TocEntry.php:12-27; src/Mpdf.php:23561-23572; src/TableOfContents.php:463-491; src/Mpdf.php:19095; src/Tag/Img.php:275-276; src/AssetFetcher.php:32-53; src/AssetFetcher.php:78-102`) Gain: Injected image markup can issue server-side local or remote requests and embed readable supported-image responses in the PDF returned to the attacker.. Blast radius: other-tenants.

### 72. TOC NAME injects attributes into reparsed TOC markup

medium · confidence high · second check: confirmed · `src/TableOfContents.php:463` · cross-unit pass · X-5bb51e3af0

- Attacker: A remote party permitted to supply a TOC or TOCPAGEBREAK NAME value but not arbitrary markup.
- Path: Attacker-controlled NAME -&gt; src/TableOfContents.php:636-641 or src/TableOfContents.php:644-650 lowercases and stores it -&gt; src/TableOfContents.php:463 concatenates it into a double-quoted id -&gt; src/TableOfContents.php:491 reparses the string with WriteHTML -&gt; src/Mpdf.php:13829-13854 extracts attacker-injected attributes.
- Missing control: The TOC identifier is not HTML-attribute encoded or restricted to a safe identifier grammar before being embedded in generated markup.
- Impact: The attacker can add CSS or other attributes to the generated TOC container, including styles that initiate attacker-selected asset retrieval through the rendering pipeline.
- Fix: Validate TOC identifiers against a conservative identifier allowlist and encode the value with htmlspecialchars\(..., ENT\_QUOTES, 'UTF-8'\) before constructing the div.
- Second check: confirmed. Lowercasing NAME does not encode quotes or markup before it is concatenated into the id and reparsed by WriteHTML. Injected background-image CSS is processed for the generated DIV and passed to the asset-fetching path. (`src/TableOfContents.php:463,491,636-650; src/Mpdf.php:13829-13854; src/Tag/BlockTag.php:910-915; src/AssetFetcher.php:78-88`) Gain: The party can break out of the generated id attribute, inject style or other attributes, and make the rendering server retrieve an attacker-selected asset.. Blast radius: other-tenants.

### 73. Unbounded bookmark level causes memory exhaustion

medium · confidence high · second check: confirmed · `src/Tag/Bookmark.php:17` · unit review · F-c8bd5b57c6

- Attacker: A remote party whose HTML is passed to mPDF for rendering controls the bookmark LEVEL attribute.
- Path: Attacker-supplied LEVEL -&gt; src/Tag/Bookmark.php:16-21 copies it without validation into bklevel -&gt; src/Mpdf.php:7152-7154 and src/Mpdf.php:23411-23422 preserve it in the outline -&gt; src/Writer/BookmarkWriter.php:39-47 inserts one synthetic bookmark per skipped level in a while loop.
- Missing control: LEVEL is not checked for integer type, non-negativity, or a reasonable upper bound before being used as an outline depth.
- Impact: A single bookmark with a very large or exponentially represented level makes PDF output allocate outline entries until the rendering worker exhausts memory or CPU, denying PDF generation and consuming shared service capacity.
- Fix: Validate LEVEL as a bounded non-negative integer before constructing objattr, rejecting or clamping values above a small documented maximum.
- Second check: confirmed. LEVEL flows unchanged through bklevel and Bookmark into each outline's l value. BookmarkWriter then appends synthetic entries in an uncapped while loop for every skipped level, with no integer, non-negativity, or upper-bound validation. (`src/Tag/Bookmark.php:12-21; src/Mpdf.php:7152-7154; src/Mpdf.php:23395-23422; src/Writer/BookmarkWriter.php:29-51`) Gain: A single large numeric level causes the writer to allocate and populate one outline entry per skipped level until CPU or memory exhaustion.. Blast radius: other-users.

### 74. Unbounded column count drives attacker-sized allocation loops

medium · confidence high · second check: confirmed · `src/Tag/Columns.php:56` · unit review · F-10d61b6baf

- Attacker: A remote party whose HTML is passed to mPDF for rendering controls the columns COLUMN-COUNT attribute.
- Path: Attacker-supplied COLUMN-COUNT -&gt; src/Tag/Columns.php:34 and src/Tag/Columns.php:56-58 forwards the raw value to SetColumns -&gt; src/Mpdf.php:24405 stores it as NbCol -&gt; src/Mpdf.php:24433-24442 iterates NbCol times while growing the ColL and ColR arrays.
- Missing control: The tag does not require an integer column count or enforce an upper bound before passing the attribute to SetColumns.
- Impact: A tiny columns element with a huge count forces millions or billions of iterations and array allocations, exhausting the rendering worker's memory or CPU and enabling repeated denial of service.
- Fix: Validate COLUMN-COUNT as an integer and enforce a reasonable maximum before calling SetColumns; also reject non-finite and non-numeric values.
- Second check: confirmed. Columns passes the attribute directly to SetColumns, which stores it as NbCol and uses it as the bound of loops that grow ColL and ColR without an integer check or upper limit. (`src/Tag/Columns.php:34,56-58; src/Mpdf.php:24405,24433-24442`) Gain: A tiny attribute can force an attacker-selected number of iterations and array entries, greatly amplifying CPU and memory consumption.. Blast radius: other-users.

### 75. HTML event attributes become executable PDF JavaScript

medium · conditional · confidence high · second check: confirmed · `src/Tag/Input.php:345` · unit review · F-fa668bc5c8

- **Holds if:** The application enables useActiveForms for attacker-influenced HTML, and the victim uses a JavaScript-capable PDF viewer and triggers the malicious field event.
- Attacker: A remote party who controls HTML and input-element event attributes that an application passes to mPDF.
- Path: Attacker-controlled ONCLICK, ONCHANGE, ONCALCULATE, ONVALIDATE, ONKEYSTROKE, or ONFORMAT attributes -&gt; src/Tag/Input.php:313-314,345-346,386-400 copies the values without validation -&gt; src/Tag/Input.php:409 serializes them into the input object -&gt; src/Form.php:203-215,492-497,533-538 forwards them as event scripts -&gt; src/Mpdf.php:27458-27464 emits PDF /S /JavaScript actions.
- Missing control: There is no trust gate specifically for importing HTML event handlers as active PDF code; enabling active forms implicitly enables all of these JavaScript attributes.
- Impact: The attacker can store arbitrary PDF JavaScript in a document delivered to a victim. When a JavaScript-capable viewer triggers the field event, the script can perform viewer-supported actions such as deceptive UI, document manipulation, and network activity.
- Fix: Do not import HTML event-handler attributes as PDF JavaScript by default. Require a separate explicit option for active scripting, defaulting to disabled, or omit these attributes when generating forms.
- Second check: confirmed. The event values are copied without a separate trust decision into form actions and ultimately written as /S /JavaScript objects; the default-disabled active-forms setting does not protect deployments that enable it for untrusted HTML. (`src/Tag/Input.php:312-314,345-346,386-400; src/Form.php:203-215,492-497,533-538; src/Mpdf.php:27458-27464`) Gain: The author can store arbitrary event-driven PDF JavaScript that runs with viewer-supported capabilities when the victim triggers it.. Blast radius: other-users.

### 76. Crafted progress attributes trigger division by zero

medium · confidence high · second check: confirmed · `src/Tag/Progress.php:52` · unit review · F-298fea07f6

- Attacker: A remote party whose HTML is passed to mPDF controls the MAX and VALUE attributes of a progress element.
- Path: HTML such as &lt;progress max="0.0" value="1"&gt; -&gt; attribute extraction at src/Mpdf.php:13829-13854 -&gt; Meter::open accepts the nonempty MAX string at src/Tag/Meter.php:15-18 and clamps VALUE to that string at src/Tag/Meter.php:29-37 -&gt; Meter::open calls Progress::makeSVG at src/Tag/Meter.php:226 -&gt; the string "0.0" is truthy at src/Tag/Progress.php:51 and the zero denominator is evaluated at src/Tag/Progress.php:52.
- Missing control: The SVG calculation does not reject or otherwise handle a range whose maximum equals its minimum. The inherited empty\(\) check does not recognize numeric-zero strings such as "0.0" as empty, and clamping preserves the truthy string.
- Impact: On supported PHP 8 runtimes, the operation throws an uncaught DivisionByZeroError and aborts PDF generation. A small untrusted document can therefore reliably fail rendering requests and repeatedly deny conversion service to other users.
- Fix: Before calculating the bar width, normalize the range numerically and skip the filled rectangle or substitute a valid default range when $max - $min is zero.
- Second check: confirmed. Meter accepts the truthy string "0.0" as MAX and preserves a nonzero VALUE, after which Progress divides by MAX minus MIN without checking for a zero denominator; no repository catch handles this error. (`src/Tag/Meter.php:15-37,226; src/Tag/Progress.php:51-52`) Gain: A very small document can abort rendering with DivisionByZeroError, allowing cheap repeated denial of conversion requests.. Blast radius: other-users.

### 77. TOC entry content is decoded into active HTML

medium · confidence high · second check: confirmed · `src/Tag/TocEntry.php:14` · unit review · F-fcc5fd5d6d

- Attacker: A remote user who is intended to control only the text of a TOC entry controls its CONTENT attribute, including HTML entities.
- Path: Entity-encoded markup in CONTENT -&gt; src/Tag/TocEntry.php:14 decodes it into literal markup and src/Tag/TocEntry.php:27 serializes it -&gt; src/Mpdf.php:7159 and src/Mpdf.php:23561 pass and store it unchanged -&gt; src/TableOfContents.php:470 concatenates it into an HTML span -&gt; src/TableOfContents.php:491 reparses that string with WriteHTML.
- Missing control: The text-only boundary is lost when CONTENT is entity-decoded and subsequently emitted without HTML encoding.
- Impact: When the TOC is generated, an attacker can inject supported HTML into the document, altering the PDF and triggering image or other resource loads permitted to the server-side mPDF instance.
- Fix: Do not decode CONTENT in open\(\); preserve its entity encoding so the later WriteHTML call renders markup as literal text. Add a regression test showing that encoded tags remain text.
- Second check: confirmed. TocEntry decodes entities in CONTENT, and TableOfContents later concatenates the result into markup and reparses it with WriteHTML without re-encoding it as text. (`src/Tag/TocEntry.php:12-27; src/Mpdf.php:7159,23561; src/TableOfContents.php:463-491`) Gain: Entity-encoded input becomes active HTML, allowing document alteration and resource loads supported by the server-side renderer.. Blast radius: other-users.

### 78. Unvalidated TOC level injects HTML attributes

medium · confidence high · second check: confirmed · `src/Tag/TocEntry.php:18` · unit review · F-507ac125e3

- Attacker: A remote user whose TOC entry is placed in HTML controls the nominally numeric LEVEL attribute.
- Path: A single-quoted LEVEL value containing double quotes and a style attribute -&gt; src/Mpdf.php:13792-13795 and src/Mpdf.php:13830-13849 preserve that value -&gt; src/Tag/TocEntry.php:18 stores it without numeric validation -&gt; src/Mpdf.php:23561 retains it -&gt; src/TableOfContents.php:466, src/TableOfContents.php:470, and src/TableOfContents.php:482 concatenate it inside double-quoted class attributes -&gt; src/TableOfContents.php:491 reparses the result as HTML.
- Missing control: LEVEL is neither restricted to an integer nor encoded for its later HTML-attribute context.
- Impact: An attacker can break out of the generated class attribute and add arbitrary attributes, including CSS that changes the document or initiates server-side resource requests.
- Fix: Reject any LEVEL containing characters other than digits, or cast it to an integer with an appropriate range check before storing it.
- Second check: confirmed. The parser preserves double quotes inside a single-quoted LEVEL value, TocEntry performs no numeric validation, and the value is interpolated unescaped into several double-quoted class attributes before reparsing. (`src/Mpdf.php:13792-13795,13829-13854; src/Tag/TocEntry.php:17-20; src/TableOfContents.php:466,470,482,491`) Gain: The user can escape the generated class attribute and inject arbitrary supported attributes, including resource-triggering CSS.. Blast radius: other-users.

### 79. Annotation attachments bypass the Phar stream-wrapper guard

medium · conditional · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:741` · history lens · X-e2c1b46690

- **Holds if:** The application enables allowAnnotationFiles, the PHP runtime automatically unserializes Phar metadata, and the attacker can reference a crafted local Phar archive with a usable gadget chain.
- Attacker: An attacker whose HTML is rendered by an application with annotation attachments enabled controls the annotation FILE attribute, including a phar:​// URI.
- Path: HTML annotation FILE -&gt; src/Tag/Annotation.php:53-54 copies the value without validation -&gt; src/Mpdf.php:7180 forwards it to Annotation\(\) -&gt; src/Mpdf.php:9977 stores it as opt.file -&gt; src/Writer/MetadataWriter.php:610-615 permits the attachment when allowAnnotationFiles is enabled -&gt; src/Writer/MetadataWriter.php:741 passes the URI to file\_get\_contents\(\), invoking the Phar stream wrapper.
- Missing control: The attachment path is not checked with StreamWrapperChecker or otherwise restricted to safe local files before the filesystem read; the equivalent asset-fetch path rejects blacklisted wrappers at src/AssetFetcher.php:41-47.
- Impact: Reading the crafted Phar URI can deserialize archive metadata and inject objects into the PHP process; with a usable gadget chain, this can execute attacker-chosen code in the PDF-rendering worker.
- Fix: Validate the annotation FILE value with StreamWrapperChecker before any filesystem operation and reject Phar and every other non-whitelisted stream wrapper.
- Second check: confirmed. The FILE value reaches file\_get\_contents without the StreamWrapperChecker applied to comparable asset-fetching paths. The configuration gate reduces exposure but does not make an untrusted HTML author's Phar URI safe; the remaining runtime, local-file, and gadget requirements justify medium severity. (`src/Tag/Annotation.php:53-54; src/Mpdf.php:7180,9977; src/Writer/MetadataWriter.php:610-615,739-744; src/AssetFetcher.php:39-47; src/Config/ConfigVariables.php:459`) Gain: A phar:​// attachment can additionally trigger Phar metadata deserialization, permitting PHP object injection and potentially code execution through a usable gadget chain.. Blast radius: other-users.

### 80. Pull-request code may inherit a write-capable repository token

medium · conditional · confidence medium · second check: confirmed · `.github/workflows/tests.yml:42` · unit review · F-dc166db189

- **Holds if:** Repository settings give these pull\_request jobs a write-capable GITHUB\_TOKEN whose useful operations exceed the PR author's rights and are not already blocked by branch or ruleset protections.
- Attacker: A collaborator able to open a same-repository pull request and modify composer scripts or tests, without otherwise having the token's repository privileges.
- Path: The collaborator's pull request triggers tests.yml:6 -&gt; actions/checkout at tests.yml:42 persists its authentication credentials by default, an inferred framework behavior -&gt; attacker-controlled Composer scripts or tests run at tests.yml:54 and tests.yml:57 and can read, exfiltrate, or use those credentials.
- Missing control: The pull-request workflows neither declare least-privilege GITHUB\_TOKEN permissions nor disable checkout's persisted credentials before executing untrusted PR code.
- Impact: The collaborator can exercise token permissions beyond their own authority, potentially modifying repository contents, tags, or other resources and compromising downstream source integrity.
- Fix: Set permissions to contents: read or none on every pull-request workflow, set persist-credentials: false on checkout, and grant any genuinely required privilege only to a separate trusted job.
- Second check: confirmed. The pull\_request workflow runs attacker-controlled dependency scripts and tests after actions/checkout without setting persist-credentials to false or declaring restrictive token permissions; exploitation depends on the external token setting stated in holds\_if. (`.github/workflows/tests.yml:5-6,40-57; composer.json:67-74`) Gain: That code can use checkout's persisted credentials to exercise any additional write permissions granted to GITHUB\_TOKEN.. Blast radius: other-users.

### 81. Quoted font names permit regex-injection denial of service

medium · confidence medium · second check: confirmed · `src/Css/NormalizeProperties.php:183` · unit review · F-e99b5486e9

- Attacker: A remote party controlling a CSS FONT shorthand value passed through HTML or a stylesheet.
- Path: CSS FONT declaration -&gt; src/Css/InlineStyleParser.php:26-61 or src/Css/CssParser.php:300-333 -&gt; src/Css/NormalizeProperties.php:66-67,125-128 -&gt; src/Css/NormalizeProperties.php:180-189. Quoted font text is concatenated directly into a PCRE pattern, so nested quantifiers combined with a failing anchor can force excessive backtracking; the PCRE runtime behavior is the inferred step.
- Missing control: The captured font name is not escaped with preg\_quote before being used as regular-expression source in either preg\_replace call.
- Impact: Crafted font declarations can consume substantial CPU during PDF generation and can also make parsing fail through invalid injected patterns.
- Fix: Escape each captured name with preg\_quote\($ffp, '/'\) before concatenating it into either pattern, or use literal string replacement instead.
- Second check: confirmed. Both preg\_replace calls concatenate the captured quoted font name directly into PCRE source without preg\_quote, so the captured text is interpreted as regex syntax rather than literal text. (`src/Css/NormalizeProperties.php:125-128,177-190`) Gain: Regex metacharacters provide pattern injection, including nested-quantifier backtracking and malformed-pattern failures that amplify or disrupt rendering work.. Blast radius: other-users.

### 82. Unescaped SVG reference IDs permit regex-injection denial of service

medium · confidence medium · second check: confirmed · `src/Image/Svg.php:3176` · unit review · F-8a446c4dc6

- Attacker: A remote party controlling xlink:href identifiers and element id attributes in an SVG rendered by mPDF.
- Path: A &lt;use&gt; reference identifier is captured at src/Image/Svg.php:3172 and concatenated unescaped into a regular expression at src/Image/Svg.php:3176, which is then run against the attacker-controlled document at src/Image/Svg.php:3176-3180. An identifier containing nested quantifiers can produce catastrophic PCRE backtracking against a crafted near-matching id; this runtime behavior is the inferred step. The tref and second use-expansion paths repeat the issue at src/Image/Svg.php:3162 and src/Image/Svg.php:3232-3237.
- Missing control: Attacker-controlled identifiers are used as regex source rather than literal text; preg\_quote\(\) is not applied before any of these dynamic patterns are evaluated.
- Impact: Crafted identifiers can consume substantial CPU up to the PCRE backtrack limit for each reference, and repeated references can tie up a rendering worker.
- Fix: Wrap every captured reference identifier with preg\_quote\($id, '/'\) before concatenating it into a pattern, including both use-expansion paths and the tref path.
- Second check: confirmed. The tref and both use-expansion paths concatenate captured identifiers directly into preg\_match patterns without preg\_quote; surrounding replacements quote other values but do not protect these lookups. (`src/Image/Svg.php:3157-3180,3227-3237`) Gain: Crafted identifiers become regex source, enabling excessive backtracking or invalid-pattern failures and allowing repeated references to consume worker CPU.. Blast radius: other-users.

### 83. Unanchored page-format regex rescans long invalid names quadratically

medium · confidence medium · second check: confirmed · `src/Mpdf.php:1642` · cross-unit pass · X-eafe8ae60f

- Attacker: A remote party whose FORMFEED or TOCPAGEBREAK SHEET-SIZE attribute is passed to WriteHTML.
- Path: Attacker-controlled SHEET-SIZE -&gt; src/Tag/FormFeed.php:12-19 forwards the unbounded string -&gt; src/Mpdf.php:1642 repeatedly attempts the unanchored greedy match -&gt; src/Mpdf.php:1646 and src/PageFormat.php:77-79 reject the resulting invalid name.
- Missing control: The page-orientation suffix match is neither anchored to the complete name nor preceded by an input-length bound, allowing repeated suffix rescans on invalid input.
- Impact: A crafted long attribute can consume disproportionate CPU and tie up a PDF-generation worker before the request is rejected.
- Fix: Anchor the orientation expression to the complete page-format name, remove the unnecessary comma from the character class, and impose a short maximum length for named formats.
- Second check: confirmed. FormFeed forwards the string without a length bound, and the unanchored greedy pattern is retried from successive offsets, rescanning the remaining suffix each time. PageFormat rejects the name only after this matching work. (`src/Tag/FormFeed.php:12-19; src/Mpdf.php:1632-1646; src/PageFormat.php:77-79`) Gain: A long invalid name can force quadratic regex scanning and consume disproportionate shared-worker CPU before rejection.. Blast radius: other-users.

### 84. PDF overwrite inflates page streams without a decoded-size limit

medium · conditional · confidence medium · second check: confirmed · `src/Mpdf.php:27291` · variant search · X-c7140f55f4

- **Holds if:** The host application exposes OverWrite\(\) to less-trusted PDFs and page compression remains enabled, as it is by default when zlib is available.
- Attacker: A remote party whose uploaded PDF is passed by a host application to Mpdf::OverWrite\(\) controls its compressed page-content streams.
- Path: Remote PDF accepted by the host application \(inferred\) -&gt; src/Mpdf.php:27231-27233 reads the supplied file -&gt; src/Mpdf.php:27268-27274 selects FlateDecode page streams -&gt; src/Mpdf.php:1347-1348,1791-1798 enables compression by default when zlib is available -&gt; src/Mpdf.php:27279-27291 passes each captured stream to gzuncompress\(\) without maximum\_length.
- Missing control: OverWrite\(\) applies no decoded-byte ceiling to attacker-controlled Flate streams before materializing and subsequently copying and recompressing them.
- Impact: A small PDF page stream can expand into a very large string and exhaust the PHP worker's memory during an overwrite request.
- Fix: Provide a configured decoded-stream byte ceiling as gzuncompress\(\)'s maximum\_length and reject the PDF when inflation fails or exceeds that ceiling.
- Second check: confirmed. OverWrite\(\) reads the supplied PDF, captures FlateDecode page streams, and passes each stream to gzuncompress\(\) without maximum\_length before replacement and recompression. The declared stream Length is not used as a decoded-size limit, and compression is enabled by default whenever zlib is available. (`src/Mpdf.php:1347-1348,1791-1798,27231-27233,27268-27299`) Gain: A small compressed page stream can expand into an attacker-amplified string during overwrite processing, potentially exhausting memory and terminating a PHP worker.. Blast radius: other-users.

### 85. Unbounded Arabic ignore loops can hang shaping

medium · conditional · confidence medium · second check: confirmed · `src/Otl.php:2957` · unit review · F-e849892a4a

- **Holds if:** The selected font supplies a prel or postl Arabic rule with a nonempty ignore list, and the deployed PHP coerces the out-of-range null character to an empty strpos needle.
- Attacker: A remote user who controls Arabic text rendered with a font that has contextual prel or postl substitutions and ignored glyphs.
- Path: Remote Arabic text -&gt; src/Otl.php:403-435 selects arabic\_shaper\(\) -&gt; src/Otl.php:2870-2892 calls get\_arab\_glyphs\(\) -&gt; src/Otl.php:2951-2965 or src/Otl.php:2968-2982 processes a contextual rule -&gt; src/Otl.php:2957-2959 and src/Otl.php:2974-2976 advance past ignored glyphs without checking whether the character index still exists.
- Missing control: Both ignore-skipping loops omit an isset\(\) boundary check; after ignored characters reach the text boundary, an out-of-range null value can be coerced to an empty strpos needle and the loop can continue incrementing indefinitely.
- Impact: A short crafted string can trap the request in an infinite CPU loop until an external timeout, tying up a PDF-generation worker and potentially flooding logs with offset warnings.
- Fix: Add isset\($chars\[$i - $ig - $k\]\) and isset\($chars\[$i + $ig + $k\]\) to the respective while conditions so reaching either boundary terminates skipping and fails the match.
- Second check: confirmed. Both while loops increment ig without first checking that the next character exists; once indexing passes the boundary, the stated null-to-empty-needle behavior makes strpos return a match position and prevents termination. (`src/Otl.php:2948-2982; src/TTFontFile.php:2188-2197`) Gain: A short sequence ending in ignored glyphs can trap shaping in an infinite CPU loop under the stated font and PHP-runtime conditions.. Blast radius: other-users.

### 86. Unvalidated watermark blend mode permits PDF syntax injection

low · confidence high · second check: confirmed · `src/WatermarkImage.php:39` · unit review · F-afa4d5307b

- Attacker: A remote user whose blend-mode string an application passes to new WatermarkImage\(\); watermark rendering and a usable image must also be configured.
- Path: Attacker-controlled $alphaBlend -&gt; src/WatermarkImage.php:39 stores the arbitrary string -&gt; src/Mpdf.php:13049 retrieves it -&gt; src/Mpdf.php:10644 passes it to SetAlpha\(\) -&gt; src/Mpdf.php:1900 prefixes it with '/' without validation -&gt; src/Mpdf.php:23381 writes it directly into an ExtGState PDF object.
- Missing control: The constructor does not restrict $alphaBlend to the finite set of PDF blend-mode names documented by SetAlpha\(\). Prefixing the value with '/' does not neutralize whitespace, delimiters, or additional PDF syntax.
- Impact: The attacker can break out of the blend-mode name and inject or corrupt ExtGState dictionary syntax, compromising generated PDF integrity and potentially making the document unparsable.
- Fix: Reject any $alphaBlend value that is not one of the supported PDF blend-mode names before storing it. Applying the same allowlist in SetAlpha\(\) would also protect its other callers.
- Second check: confirmed. The constructor preserves the string, SetAlpha merely prefixes it with \`/\`, and \_putextgstates concatenates the result directly into a PDF object. Whitespace and PDF delimiters therefore remain active rather than being validated or encoded. (`src/WatermarkImage.php:32-39; src/Mpdf.php:1900,10644,23379-23383`) Gain: The string can inject ExtGState dictionary syntax or corrupt the generated PDF beyond the intended blend-mode field.. Blast radius: other-users.

### 87. Spot color names permit PDF object injection

low · confidence high · second check: confirmed · `src/Writer/ColorWriter.php:35` · unit review · F-c8d83c5266

- Attacker: A remote party whose spot-color name is passed by an application to AddSpotColor\(\).
- Path: Attacker-controlled color name -&gt; src/Mpdf.php:3351-3357 performs only trim and uppercase conversion -&gt; src/Writer/ColorWriter.php:31-39 writes the name into a /Separation colorspace after replacing only spaces.
- Missing control: PDF Name delimiters, comments, line breaks, and other non-regular bytes are not rejected or escaped.
- Impact: A crafted name can change the generated colorspace object or make the PDF unparsable, allowing document-structure corruption when attacker-supplied color data is used in a victim's document.
- Fix: Serialize the spot-color name with complete PDF \#xx Name escaping, or reject every character outside a conservative color-name allowlist.
- Second check: confirmed. AddSpotColor only trims and uppercases the name, while ColorWriter replaces literal spaces but performs no general PDF Name encoding. Other delimiters, comments, and line breaks are consequently emitted as active PDF syntax. (`src/Mpdf.php:3351-3357; src/Writer/ColorWriter.php:31-39`) Gain: PDF delimiters and line breaks in the name can alter or corrupt the colorspace object rather than remain part of a name.. Blast radius: other-users.

### 88. Malicious font names can inject PDF font dictionary syntax

low · confidence high · second check: confirmed · `src/Writer/FontWriter.php:303` · unit review · F-592adb0e09

- Attacker: A remote party who supplies a font file that an application registers or selects for PDF generation.
- Path: Attacker-controlled font name-table fullName -&gt; src/Fonts/MetricsGenerator.php:26 and 93-96 removes only spaces and parentheses -&gt; src/Writer/FontWriter.php:286-315 and 369-379 concatenates the resulting name directly into /BaseFont and /FontName entries.
- Missing control: Font names are not encoded as PDF Names; the upstream partial sanitization leaves slashes, brackets, angle brackets, percent signs, line breaks, and other delimiters active.
- Impact: A malicious font can alter font dictionary structure or produce a malformed output PDF, compromising document integrity and potentially availability for recipients.
- Fix: Apply a single complete PDF Name encoder at every font-name output site, including subset names, instead of relying on the partial name cleanup in MetricsGenerator.
- Second check: confirmed. When a safe PostScript name is unavailable, fullName can come from the unrestricted full-name record, and MetricsGenerator removes only spaces and parentheses. FontWriter then concatenates that result directly after \`/BaseFont\` and \`/FontName\`, leaving other PDF delimiters active. (`src/TTFontFile.php:731-785; src/Fonts/MetricsGenerator.php:26,93-96; src/Writer/FontWriter.php:286-315,369-379`) Gain: A crafted name can additionally inject outer PDF font-dictionary syntax or make the document malformed.. Blast radius: other-users.

### 89. Custom property keys permit PDF syntax injection

low · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:174` · unit review · F-c6c0b913a3

- Attacker: A remote party whose metadata key is passed by an application to AddCustomProperty\(\).
- Path: Attacker-controlled property key -&gt; src/Mpdf.php:1831-1834 stores the key unchanged -&gt; src/Writer/MetadataWriter.php:173-175 concatenates it directly after '/' in the document information dictionary.
- Missing control: The custom property key is neither validated as a safe PDF Name nor encoded with PDF Name escapes.
- Impact: Delimiters and whitespace in the key can alter or terminate the information dictionary, allowing unauthorized metadata changes or generation of a malformed PDF and undermining document integrity and availability.
- Fix: Validate keys against a conservative PDF Name allowlist or encode every delimiter, whitespace character, and non-regular byte using PDF \#xx Name escaping before output.
- Second check: confirmed. AddCustomProperty stores the key unchanged and MetadataWriter writes it directly after \`/\` without PDF Name validation or escaping. The enclosing information dictionary is subsequently closed normally, so attacker-supplied delimiters can change its syntax before that point. (`src/Mpdf.php:1831-1834,10069-10078; src/Writer/MetadataWriter.php:173-175`) Gain: The key can inject information-dictionary syntax, modify unintended metadata, or corrupt the generated PDF.. Blast radius: other-users.

### 90. Associated-file metadata is emitted as unescaped PDF Names

low · confidence high · second check: confirmed · `src/Writer/MetadataWriter.php:280` · unit review · F-16e52e25eb

- Attacker: A remote party whose associated-file relationship or MIME metadata is passed to SetAssociatedFiles\(\).
- Path: Attacker-controlled AFRelationship or mime value -&gt; src/Mpdf.php:1859-1862 stores the associated-file array unchanged -&gt; src/Writer/MetadataWriter.php:279-280 concatenates AFRelationship after '/', while lines 300-301 apply escapeSlashes\(\) to mime, which escapes only slashes and leaves all other PDF delimiters and whitespace active.
- Missing control: AFRelationship is not restricted to registered relationship values, and MIME values are not fully serialized as PDF Names.
- Impact: Crafted metadata can inject additional tokens into the Filespec or EmbeddedFile dictionaries or make the output malformed, compromising the integrity and availability of documents delivered to recipients.
- Fix: Restrict AFRelationship to the supported PDF/A enumeration and encode MIME values with a complete PDF Name serializer rather than escapeSlashes\(\).
- Second check: confirmed. SetAssociatedFiles\(\) stores both fields unchanged, AFRelationship is concatenated directly, and escapeSlashes\(\) encodes only '/' rather than all PDF Name delimiters and whitespace. (`src/Mpdf.php:1859-1862; src/Writer/MetadataWriter.php:279-301; src/Writer/BaseWriter.php:111-114`) Gain: Delimiters and whitespace can inject additional PDF tokens into the Filespec or EmbeddedFile objects or make the delivered document malformed.. Blast radius: other-users.

### 91. Repeated whole-page transform rewrites allow quadratic rendering cost

low · confidence high · second check: confirmed · `src/Writer/PageWriter.php:140` · unit review · F-94c870b7b0

- Attacker: A remote party whose HTML an application passes to mPDF, controlling the number of images with CSS transforms.
- Path: Attacker-supplied HTML containing many transformed images -&gt; src/Tag/Img.php:406-407 records each transform -&gt; src/Mpdf.php:7221 and src/Mpdf.php:7411 emit a BTR/ETR marker pair for each image -&gt; src/Writer/PageWriter.php:139-140 performs a whole-page regular-expression replacement and string concatenation once per pair -&gt; cumulative CPU and memory copying grow quadratically with the number of transforms.
- Missing control: The transform cleanup has no single-pass processing or work bound. Each marker pair causes another replacement and copy of the remaining page content.
- Impact: An attacker who can request PDF generation can consume disproportionate CPU and memory, tying up PHP workers and delaying service to other users.
- Fix: Process the transform markers in one pass, collecting the extracted transform bodies separately and constructing the final page stream once instead of repeatedly replacing and concatenating the whole page.
- Second check: confirmed. Each transformed image emits a BTR/ETR pair, and the writer loops once per pair while rescanning and replacing the remaining whole-page string, producing cumulative quadratic work. (`src/Tag/Img.php:405-410; src/Mpdf.php:7217-7222,7409-7412; src/Writer/PageWriter.php:138-141`) Gain: Repeated whole-page matching, replacement, and concatenation adds quadratic CPU and copying overhead, increasing the chance that shared PHP workers are tied up.. Blast radius: other-users.

### 92. Small temporary filename namespace permits cross-render image collisions

low · confidence medium · second check: confirmed · `src/Css/CssLoader.php:178` · unit review · F-0db84810b9

- Attacker: A remote user submitting CSS data URI images while another user's PDF is being rendered with the same configured temporary directory can repeatedly attempt filename collisions.
- Path: Attacker data URI -&gt; src/Css/CssLoader.php:178 selects only 10,000 possible random values for each image index and extension -&gt; src/Cache.php:103-112 atomically renames over the resulting shared pathname without a no-clobber check -&gt; a concurrent victim whose generated name collides subsequently has its referenced image read from that pathname by the renderer; that final read timing is the inferred step.
- Missing control: Temporary image names are neither collision-resistant nor exclusive to a render, and the final rename does not prevent replacing an existing live image.
- Impact: With a successful collision and favorable timing, an attacker can substitute image content in another user's generated PDF; the narrow race and repeated attempts required keep severity low.
- Fix: Use a per-render private directory or the securely created temporary file itself, and use collision-resistant random names with exclusive no-clobber creation rather than renaming over predictable shared paths.
- Second check: confirmed. The filename has only 10000 random values per index and extension, Cache::write\(\) renames over an existing destination without a no-clobber check, and the renderer subsequently reads that pathname while fetching the image. (`src/Css/CssLoader.php:170-180; src/Cache.php:103-112; src/Mpdf.php:2189-2191; src/Image/ImageProcessor.php:188-197`) Gain: A colliding rename can replace a victim's pending temporary image with attacker-chosen bytes, causing image substitution in the victim's PDF.. Blast radius: other-users.

### 93. Image errors allow multiline log injection

low · conditional · confidence medium · second check: confirmed · `src/Image/ImageProcessor.php:584` · unit review · F-6dd7d3bc92

- **Holds if:** The configured PSR-3 logger writes the message to a line-oriented destination without escaping control characters.
- Attacker: A remote party controls an image source string containing carriage returns, newlines, or other log control characters.
- Path: Attacker-controlled image source -&gt; unknown var: image path reaches imageError\(\) at src/Image/ImageProcessor.php:136-139 -&gt; raw file value interpolated into the warning at src/Image/ImageProcessor.php:584.
- Missing control: The log message does not neutralize line breaks or control characters in the attacker-controlled image identifier.
- Impact: The attacker can forge apparent log entries or corrupt line-oriented audit records, obscuring subsequent investigation.
- Fix: Escape control characters in the file identifier before interpolation, or place it in structured logger context with safe serialization.
- Second check: confirmed. Public image loading preserves the supplied identifier through failure paths, and imageError\(\) interpolates the complete value directly into the warning without neutralizing line breaks or other controls. (`src/Mpdf.php:8870-8875; src/Image/ImageProcessor.php:127-139,188-197,576-585`) Gain: Unneutralized line breaks or control characters can forge apparent entries or corrupt shared line-oriented audit records.. Blast radius: other-users.

## Facts for the owners

Each item is a candidate that one fact outside what the agents could read decides: in a deployed setting, another service, or another repository. Check the fact; when it holds, the candidate is a defect.

- Whether setasign/fpdi populates importedLink.pdfObject with the original source annotation dictionary, including its A and AA entries; read setasign/fpdi FpdiTrait::importPage\(\) and its external-link/Page::getExternalLinks\(\) handoff. (`src/Writer/MetadataWriter.php:565-571`) Candidate: Imported links copy active annotation entries from untrusted PDFs
- PHP's HTTP stream wrapper is available for fopen and file\_get\_contents, for example when allow\_url\_fopen is enabled, and the attacker-selected destination is reachable. Decides the conditional finding X-b4b93518f1.
- The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder. Decides the conditional finding F-52301fc473.
- The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder. Decides the conditional finding F-fff632b43f.
- The PHP deployment lacks GD GIF read support, causing src/Image/ImageProcessor.php:1321-1366 to select this native decoder. Decides the conditional finding F-31f66a7b05.
- The deployment enables anchor2Bookmark for an mPDF instance that renders less-trusted HTML. Decides the conditional finding F-fe2d01c40f.
- The deployment enables allowAnnotationFiles for an mPDF instance that renders less-trusted HTML and returns the generated PDF to that party. Decides the conditional finding F-d85947fc49.
- The rendering application enables allowAnnotationFiles, PHP URL-aware file reads are enabled for the supplied scheme, and the attacker can retrieve the resulting PDF. Decides the conditional finding X-47379ad177.
- The application enables allowAnnotationFiles, PHP URL reads are enabled for file\_get\_contents, and the generated PDF is returned to the attacker. Decides the conditional finding X-1efe4fa0ef.
- The installed FPDI version populates importedLink.pdfObject with the source PDF's original annotation dictionary, as this writer and the repository's imported-link tests assume. Decides the conditional finding F-de282102fd.
- The installation executes this root-package post-install script and uses the resulting default tmp/ directory on a host with untrusted local accounts. Decides the conditional finding F-47274873e6.
- The script is reachable through a PHP-enabled web route, its relative ../tmp path contains other users' PDFs, and their basenames are known or guessable. Decides the conditional finding F-e035c33e54.
- The script is PHP-web-accessible and another principal can create symlinks in its resolved ../tmp directory, as the default world-writable installation permits on supporting systems. Decides the conditional finding F-67b004f158.
- The deployment uses the default cURL client and has no outer execution deadline that terminates a slow response. Decides the conditional finding F-8f3284e20a.
- The application renders attacker-influenced HTML with useActiveForms enabled; the repository default is false. Decides the conditional finding F-964a20d205.
- The configured mPDF temporary directory is writable by a local principal with fewer privileges than the mPDF process. Decides the conditional finding F-bcaa7f378d.
- The deployment has GD PNG support and GD accepts the indexed PNG, selecting the conversion branch at src/Image/ImageProcessor.php:885-895. Decides the conditional finding X-63d613f0d5.
- The application enables useActiveForms for attacker-influenced HTML, and the victim uses a JavaScript-capable PDF viewer and triggers the malicious field event. Decides the conditional finding F-fa668bc5c8.
- The application enables allowAnnotationFiles, the PHP runtime automatically unserializes Phar metadata, and the attacker can reference a crafted local Phar archive with a usable gadget chain. Decides the conditional finding X-e2c1b46690.
- Repository settings give these pull\_request jobs a write-capable GITHUB\_TOKEN whose useful operations exceed the PR author's rights and are not already blocked by branch or ruleset protections. Decides the conditional finding F-dc166db189.
- The host application exposes OverWrite\(\) to less-trusted PDFs and page compression remains enabled, as it is by default when zlib is available. Decides the conditional finding X-c7140f55f4.
- The selected font supplies a prel or postl Arabic rule with a nonempty ignore list, and the deployed PHP coerces the out-of-range null character to an empty strpos needle. Decides the conditional finding F-e849892a4a.
- The configured PSR-3 logger writes the message to a line-oriented destination without escaping control characters. Decides the conditional finding F-6dd7d3bc92.

## Refuted and not security

The second check refuted each of these, or found no security effect. The checker is a model too: read the reason before you close one.

- F-b19c251aad: CMYKA input bypasses the PDF/X CMYK-only restriction. not-security: The RGB-emission bug is real, but its demonstrated effect is noncompliant or incorrectly colored output for the supplied document, not a confidentiality, privilege, or cross-principal security impact. (`src/Color/ColorSpaceRestrictor.php:190-210; src/Mpdf.php:3361-3375`)
- F-0da7068743: Zero text-circle radius reaches division by zero. not-security: The radius is accepted as zero, making the circumference zero before \`$t / $u\` is evaluated. The demonstrated consequence is limited to failure of the attacker's current conversion request, with no shared-service or other-user impact shown. (`src/Tag/TextCircle.php:40-46; src/DirectWrite.php:298,349`)
- F-f2a83954b9: Zero-radius SVG arcs reach division by zero. not-security: The zero-radius branch is empty, so execution falls through to center parameterization and divisions involving zero radii. Only termination of the current conversion is demonstrated, which is a robustness defect without an independent security impact. (`src/Image/Svg.php:2060-2064,2094-2105`)
- F-6d10d734d7: Trailing Khmer coeng triggers an out-of-bounds read. not-security: For a trailing coeng, the first \`&amp;&amp;\` operand is true and \`info\[$i + 1\]\` is read beyond the syllable. Debug mode can turn the recorded warning into an exception at Output, but the effect remains confined to the current request. (`src/Shaper/Indic.php:707-708; src/Mpdf.php:9519-9528`)
- F-2917ffe6ca: Myanmar dotted-circle insertion reads past the glyph array. not-security: The loop exits with \`idx\` equal to the array length and line 333 unconditionally reads \`info\[$idx\]\`. Although debug mode can abort Output after the warning, no effect beyond the attacker's current conversion request is shown. (`src/Shaper/Myanmar.php:321-333; src/Mpdf.php:9519-9528`)
- F-d6177f34ec: Equal meter bounds cause division by zero. not-security: The attributes preserve a zero-width range and line 481 divides by \`$max - $min\` without a guard. The result is a request-local rendering failure, not a demonstrated denial of service to other users or a shared service. (`src/Tag/Meter.php:15-37,226,480-481`)
- F-a38034f11b: Zero text-circle radius causes division by zero. not-security: The zero radius is stored without validation and produces a zero circumference used as the divisor at line 349. This duplicates the request-local failure described by F-0da7068743 and shows no independent security impact. (`src/Tag/TextCircle.php:40-46; src/DirectWrite.php:298,349`)
- F-b150e0d2e4: Negative code points cause an unchecked array lookup. not-security: The lower-bound check is indeed missing and a negative shifted key reaches the array lookup. Under the stated condition the exception ends the attacker's own operation, with no demonstrated shared-service or other-user security effect. (`src/Ucdn.php:116-127,1786-1787`)
- X-9c2c7bc041: Custom meter types divide by zero when MIN equals MAX. not-security: The zero denominator is reachable and is not guarded, but the demonstrated effect is only an exception aborting the request that is rendering the attacker's own HTML. No shared-worker persistence or cross-user availability effect is shown. (`src/Tag/Meter.php:15-27,226,334-356,395-417`)
- X-7641935865: Roman ordered lists abort on START above 3999. not-security: START is not range-checked and DecToRoman throws above 3999 without a local fallback or catch. The demonstrated consequence is confined to the request rendering the attacker's own list, with no shared-service impact shown. (`src/Tag/BlockTag.php:145-146,200,251-257; src/Conversion/DecToRoman.php:44-46`)
- X-125632dbf7: Linear gradients read omitted coordinates despite computing defaults. not-security: The code computes defaulted coordinates but then reads the original optional array keys during the angle calculation. The demonstrated consequence is diagnostic noise and possible termination of only the request rendering the attacker's own SVG, which is a robustness defect rather than a security im (`src/Image/Svg.php:588-607,629-630,1352-1359,3508-3525`)
- X-f3a751ad7b: Radial gradients still read missing center coordinates. not-security: Defaulted center coordinates are computed, but the angle calculation directly reads the original x0 and y0 entries. The resulting warnings can disrupt only the attacker's own PDF job under the stated host configuration, with no demonstrated effect on another principal. (`src/Image/Svg.php:829-838,890-898,3539-3560`)
- X-6cdadcdc55: Polyline and polygon handlers omit points-attribute defaults. not-security: Both handlers read points without checking it, pass an empty coordinate list onward, and the renderers index missing offsets. This is malformed-input handling that affects only the submitted document's render, not a demonstrated security boundary. (`src/Image/Svg.php:2326-2330,2356-2359,3808-3820,3827-3839`)
- X-cefea8ebfc: Rectangle rendering indexes absent width and height attributes. not-security: The rect handler conditionally copies width and height, while svgRect unconditionally reads both resulting keys. The claimed outcome is confined to diagnostics and cancellation of the attacker's own rendering request. (`src/Image/Svg.php:2226-2235,3674-3717`)
- X-32dc51459b: Circle and ellipse rendering indexes absent radii. not-security: The shape handlers omit rx and ry when the source radii are absent, and svgEllipse reads both keys without defaults. The real behavior is a robustness problem affecting only the submitted document's own render. (`src/Image/Svg.php:2291-2302,3724-3752,3759-3787`)
- X-15387392a4: Gradient definitions unconditionally read the id attribute. not-security: Both gradient handlers directly read and register attribs.id without checking that it exists. The missing-key warnings and possible failure of only the attacker's own PDF job do not establish a security impact. (`src/Image/Svg.php:3498-3525,3529-3560`)

## Incident-specific addendum: unsafe deserialization through forged inline-object markers

Added after the original audit to assess the reported incidents involving `financio-api` and `api.abssconnect.com`. The owner-supplied narrative of HTML originating in an imported spreadsheet, storage in an invoice memo, unescaped insertion into PDF HTML, and a resulting file-write impact belongs specifically to **financio-api**. The subsequently supplied detailed application remediation report belongs specifically to **api.abssconnect.com**. These are separate evidence sets. This is a focused source and history analysis, not a new entry in the 93-finding totals above; neither application repository nor its deployed dependency versions was independently inspected in this session.

### Conclusion

The reported spreadsheet-memo-to-PDF incident most closely matches unsafe deserialization in mPDF's inline-object attribute parser in `src/Mpdf.php`. The primary affected component is `_getObjAttr()` at `src/Mpdf.php:9104-9114`, reached when text containing a reconstructed internal object marker is rendered as an inline object.

This is distinct from the audit's conditional annotation-attachment finding `X-e2c1b46690`, which concerns `phar://` values passed to `file_get_contents()` at `src/Writer/MetadataWriter.php:741`.

### Attack and rendering path

1. **Owner-reported financio-api path:** an attacker supplies HTML through an imported spreadsheet invoice memo. financio-api stores that value and incorporates it into HTML passed to `Mpdf::WriteHTML()` without escaping it or otherwise preserving its plain-text boundary.
2. Numeric character references representing mPDF's internal three-byte object marker survive HTML processing. The marker constant is declared at `src/Mpdf.php:40`.
3. The literal-byte replacement in `AdjustHTML()` at `src/Mpdf.php:27210` does not remove the numeric-character-reference form before entity decoding.
4. Core-font conversion at `src/Mpdf.php:13487-13493`, or the `<tts>`, `<ttz>`, and `<tta>` conversion at `src/Mpdf.php:13537-13543`, can reconstruct the marker bytes in rendered text.
5. The renderer recognizes the reconstructed marker as an inline object at `src/Mpdf.php:7859-7860` and calls `_getObjAttr()`.
6. `_getObjAttr()` parses the marker payload and calls `unserialize($sp['objattr'])` without `allowed_classes => false` at `src/Mpdf.php:9114`.
7. PHP instantiates any named class available in the rendering process. A usable property-oriented-programming gadget in the application's installed dependencies determines the resulting filesystem or code-execution impact. The financio-api owner reports that this chain enabled server-side file writing; the specific write-capable gadget was not supplied or independently verified here.

The relevant boundary is not ordinary HTML injection alone: the decisive defect is that attacker-controlled text becomes serialized object data and reaches PHP `unserialize()` with class instantiation enabled.

### CVE-2026-142523 verification

The official CVE record was retrieved from the MITRE CVE API and confirms this mechanism:

- CVE: [CVE-2026-142523](https://www.cve.org/CVERecord?id=CVE-2026-142523)
- Published: 10 December 2026
- Assigner: Wordfence
- CWE: CWE-502, Deserialization of Untrusted Data
- Published CVSS 3.1: 6.8 Medium (`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H`)
- Affected product named by the CVE: `mPDF add-on for RTL and Unicode Support` through version 1.3.0, via its bundled mPDF code and the `customer_note` parameter

The CVE describes encoded `&#187;&#164;&#172;` marker text surviving sanitization, reconstruction through `mb_convert_encoding()` in a core-font context, and subsequent unrestricted deserialization by `_getObjAttr()`.

**Impact clarification and attribution:** the **financio-api owner reports arbitrary file writing**, but this session did not independently reproduce that outcome or identify its gadget. Separately, the published CVE demonstrates arbitrary **file deletion in the named WordPress product** through `Wtpklistpdf\Dompdf\Cpdf::__destruct()`, which iterates `imageCache` and calls `unlink()`. The CVE does not itself establish financio-api's file-write impact, which requires a suitable write-capable gadget in financio-api's deployed dependencies. The unsafe-deserialization primitive is shared, but the two impacts and evidence owners must not be conflated. No file-write impact has been supplied for api.abssconnect.com by this clarification.

### Fixed source and versions

The local mPDF history contains the directly relevant fix:

- Commit: `01b7794488bd5e64092f8772aa321c0d3354bef6`
- Subject: `Unserialize object attributes without classes and stop text forging the object marker`
- Fixed release: mPDF v8.3.3
- The fix is also included in v8.4.0

The patch replaces the vulnerable call with a shared `unserializeObjAttr()` helper. On PHP 7.0 and later it calls `unserialize($serialized, ['allowed_classes' => false])` and accepts only array results. It also removes the internal marker from text in core-font and `<tts>`, `<ttz>`, and `<tta>` processing paths.

The regression test `tests/Mpdf/ObjectInjectionTest.php` in v8.3.3 covers forged markers in paragraphs, table cells, numeric entities, core-font selections, and the three special text tags, as well as confirming that genuine inline objects still render.

**PHP 5.6 limitation:** the compatibility branch still uses unrestricted `unserialize()` because deserialization options are unavailable on that runtime. Applications requiring this trust boundary should upgrade to a supported PHP version rather than rely on the marker-stripping change alone.

The audited commit `239c2a9c8f4edcaa767fff5c45075f6b02c633f7` is two commits before v8.3.3 and retains the vulnerable raw `unserialize()` calls. Its `development` branch contains the fix in later history; applications must verify their installed package version rather than infer exposure from the current branch.

A related preceding commit, `f24f3a4cc3ca0a98084a7fbba39314e3638eff92`, rechecks stream wrappers after asset-path resolution to close a separate `phar://` bypass. That fix does not replace the inline-object deserialization fix.

### Required actions for financio-api and api.abssconnect.com

1. Read each environment's deployed `composer.lock` and installed `vendor/mpdf/mpdf` package version. Treat versions before v8.3.3 as containing this vulnerable parser unless an equivalent backport is present.
2. Upgrade to mPDF v8.4.0 where compatible, or at least v8.3.3 for this specific issue, and run the applications' PDF regression suites before deployment.
3. Trace imported invoice-memo values into every `WriteHTML()` call. When a memo is plain text, encode it with `htmlspecialchars()` using the application's expected output encoding before inserting it into the PDF HTML template.
4. Do not use marker stripping, `wp_kses`, generic HTML sanitization, or `strip_tags` as a substitute for the library upgrade. The published attack uses numeric character references that can survive such processing.
5. Review the complete installed dependency set for POP gadgets, especially classes implementing `__wakeup()`, `__unserialize()`, or `__destruct()` with filesystem operations. Establish the actual impact from the deployed gadget inventory rather than assuming either file writing or deletion.
6. For incident response, preserve the original imported spreadsheet, stored memo value, generated PDF request, PHP and package versions, relevant application and web-server logs, and evidence of changed or deleted files. Check whether vulnerable PDF-generation endpoints were reachable by lower-privileged users.
7. Rotate secrets if investigation shows that configuration files or credentials were deleted, modified, disclosed, or otherwise accessed. Apply the same containment and dependency review to both applications and any other service rendering attacker-influenced HTML with the affected mPDF version.

### Attribution and residual application-level uncertainty

The subsequently supplied detailed application remediation guide—including the Blade/PHP template paths, controller line numbers, mPDF lockfile 8.3.1 versus installed-tree 8.2.7 mismatch, PhpSpreadsheet 1.25.2 lock, package-version recommendations, renderer options, and closure checklist—belongs **specifically to `api.abssconnect.com`, not `financio-api`**. The HTML dashboard reproduces that guide under an explicit api.abssconnect.com-only scope and corrects its outdated mPDF version conclusion using the v8.3.3 fix verified above.

financio-api has an owner-reported incident narrative, but no equivalent detailed application-source evidence or dependency inventory has been supplied for it. The general parser analysis, upgrade recommendation, output-encoding requirement, gadget-chain review, and incident-response guidance apply to both applications only as shared mPDF security guidance. They do not transfer api.abssconnect.com's reported templates, routes, or installed versions to financio-api, and they do not transfer financio-api's reported file-write impact to api.abssconnect.com.

This analysis identifies the matching mPDF component from source, project history, regression tests, and the official CVE record. It does not independently confirm the exact routes, deployed versions, sanitization behavior, available gadget chains, or filesystem outcome in either application. The api.abssconnect.com details are supplied reporting reproduced for remediation tracking; financio-api requires its own application and environment inspection.

## Sources

- report/findings.json
- report/cross-unit/cross-unit.json
- report/history/cross-unit.json
- report/variants/cross-unit.json
- Incident addendum: `src/Mpdf.php` in the audited revision and v8.3.3, commits `01b7794` and `f24f3a4`, v8.3.3 `tests/Mpdf/ObjectInjectionTest.php`, and the official MITRE record for CVE-2026-142523

<sub>Automated review. It does not replace human review.</sub>
