/*
 * Copyright 2002-2020 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.web.servlet.function;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.handler.PathPatternsTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * @author Arjen Poutsma
 */
class PathResourceLookupFunctionTests {

	@Test
	void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/child/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("org/springframework/web/servlet/function/child/response.txt").getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void notFound() {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/foo.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isFalse();
	}

	@Test
	void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		ServerRequest request = initRequest("GET", "/resources/foo");

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result.isPresent()).isTrue();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}

	@Test  // gh-33689
	void encodedPathWithinLocation() throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isPresent();

		File expected = new ClassPathResource("child/response.txt", getClass()).getFile();
		assertThat(result.get().getFile().getCanonicalFile()).isEqualTo(expected.getCanonicalFile());
	}

	@ParameterizedTest  // gh-33689
	@ValueSource(strings = {
			"..%2Fresponse.txt",
			"%2E%2E%2Fresponse.txt",
			"test%2F..%2F..%2Fresponse.txt",
			"..%252Fresponse.txt",
			"%252E%252E%252Fresponse.txt",
			"%2E%2E%252Fresponse.txt",
			"%2F%2F%2E%2E%2F%2F%2E%2E%2Ffunction%2Fresponse.txt"
	})
	void encodedTraversalPathIsRejected(String requestPath) throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/" + requestPath);

		assertThat(function.apply(request)).isEmpty();
	}

	@ParameterizedTest  // CVE-2024-38819
	@ValueSource(strings = {
			"link/%2e%2e/secret.txt",
			"link/%2E%2E/secret.txt",
			"link%2F..%2Fsecret.txt",
			"link/../secret.txt"
	})
	void traversalThroughSymbolicLinkIsRejected(String requestPath, @TempDir Path tempDir) throws Exception {
		Resource location = symbolicLinkLocation(tempDir);
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);

		// Resources reachable through the link within the location are still served
		assertThat(function.apply(initRequest("GET", "/resources/link/inside.txt"))).isPresent();

		// "link/.." resolves outside the location on the file system
		assertThat(function.apply(initRequest("GET", "/resources/" + requestPath))).isEmpty();
	}

	@Test  // CVE-2026-41843
	void protectedDirectoryIsRejectedRegardlessOfCase(@TempDir Path tempDir) throws Exception {
		Path locationDir = Files.createDirectory(tempDir.resolve("public"));
		Files.write(locationDir.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));
		Path webInf = Files.createDirectory(locationDir.resolve("web-inf"));
		Files.write(webInf.resolve("web.xml"), "secret".getBytes(StandardCharsets.UTF_8));
		Path metaInf = Files.createDirectory(locationDir.resolve("meta-inf"));
		Files.write(metaInf.resolve("MANIFEST.MF"), "secret".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(locationDir.toString() + "/"));

		// A legitimate resource under the location is still served
		assertThat(function.apply(initRequest("GET", "/resources/response.txt"))).isPresent();

		// Lower/mixed case variants of the protected directories must be rejected
		assertThat(function.apply(initRequest("GET", "/resources/web-inf/web.xml"))).isEmpty();
		assertThat(function.apply(initRequest("GET", "/resources/Web-Inf/web.xml"))).isEmpty();
		assertThat(function.apply(initRequest("GET", "/resources/meta-inf/MANIFEST.MF"))).isEmpty();
		assertThat(function.apply(initRequest("GET", "/resources/Meta-Inf/MANIFEST.MF"))).isEmpty();

		// ... including encoded variants
		assertThat(function.apply(initRequest("GET", "/resources/%77eb-inf/web.xml"))).isEmpty();
		assertThat(function.apply(initRequest("GET", "/resources/%6Deta-inf/MANIFEST.MF"))).isEmpty();
	}

	/**
	 * Create {@code <tempDir>/static/} as location, with {@code static/link}
	 * pointing to {@code <tempDir>/other/}, so that {@code static/link/../secret.txt}
	 * resolves to {@code <tempDir>/secret.txt}, outside of the location.
	 */
	private static Resource symbolicLinkLocation(Path tempDir) throws IOException {
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path otherDir = Files.createDirectory(tempDir.resolve("other"));
		Files.write(otherDir.resolve("inside.txt"), "inside".getBytes(StandardCharsets.UTF_8));
		Path staticDir = Files.createDirectory(tempDir.resolve("static"));
		try {
			Files.createSymbolicLink(staticDir.resolve("link"), otherDir);
		}
		catch (IOException | UnsupportedOperationException ex) {
			assumeTrue(false, "Symbolic links not supported: " + ex);
		}
		assertThat(Files.exists(staticDir.resolve("link").resolve("../secret.txt"))).isTrue();
		return new FileSystemResource(staticDir.toString() + "/");
	}

	private static Resource fileSystemLocation() throws Exception {
		File dir = new ClassPathResource("org/springframework/web/servlet/function/child/").getFile();
		return new FileSystemResource(dir.getPath() + "/");
	}

	private ServerRequest initRequest(String httpMethod, String requestUri) {
		return new DefaultServerRequest(
				PathPatternsTestUtils.initRequest(httpMethod, requestUri, true),
				Collections.emptyList());
	}

}
