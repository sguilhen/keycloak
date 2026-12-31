/*
 * Copyright 2026 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.tests.admin.authz.fgap;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.core.Response;

import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderMapperSyncMode;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.IdentityProviderMapperRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.idm.authorization.UserPolicyRepresentation;
import org.keycloak.testframework.annotations.InjectAdminClient;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.realm.ClientBuilder;
import org.keycloak.testframework.util.ApiUtil;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.keycloak.authorization.fgap.AdminPermissionsSchema.CLIENTS;
import static org.keycloak.authorization.fgap.AdminPermissionsSchema.MANAGE;
import static org.keycloak.authorization.fgap.AdminPermissionsSchema.VIEW;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Checks that updating a client through the admin API only rewrites the role references of identity provider mappers
 * when the client ID is actually changed, for an administrator that is only granted fine-grained admin permissions
 * (v2) on the client.
 */
@KeycloakIntegrationTest
public class ClientIdChangeIdpMapperTest extends AbstractPermissionTest {

    private static final String IDP_ALIAS = "test-idp";
    private static final String CLIENT_ID = "myclient";
    private static final String SIBLING_CLIENT_ID = "myclient.sub";
    private static final String ROLE_NAME = "admin";

    @InjectAdminClient(mode = InjectAdminClient.Mode.MANAGED_REALM, client = "myclient", user = "myadmin")
    Keycloak realmAdminClient;

    private ClientRepresentation myclient;
    private String mapperId;
    private String siblingMapperId;

    @BeforeEach
    public void createMappers() {
        myclient = realm.admin().clients().findByClientId(CLIENT_ID).get(0);

        // a realm role that has the same name as the client role referenced by the mapper
        realm.admin().roles().create(new RoleRepresentation(ROLE_NAME, null, false));
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(ROLE_NAME, null, false));

        ClientRepresentation sibling = ClientBuilder.create(SIBLING_CLIENT_ID).build();
        String siblingId;
        try (Response response = realm.admin().clients().create(sibling)) {
            siblingId = ApiUtil.getCreatedId(response);
        }
        realm.admin().clients().get(siblingId).roles().create(new RoleRepresentation(ROLE_NAME, null, false));

        IdentityProviderRepresentation idp = new IdentityProviderRepresentation();
        idp.setAlias(IDP_ALIAS);
        idp.setProviderId("oidc");
        idp.setEnabled(true);
        try (Response response = realm.admin().identityProviders().create(idp)) {
            assertEquals(Response.Status.CREATED.getStatusCode(), response.getStatus());
        }

        mapperId = createMapper("client-role-mapper", CLIENT_ID + "." + ROLE_NAME);
        siblingMapperId = createMapper("sibling-client-role-mapper", SIBLING_CLIENT_ID + "." + ROLE_NAME);
    }

    @Test
    public void partialUpdateWithoutClientIdDoesNotRewriteMapperAsFgapClientManager() {
        grantManageOnMyClient();

        // the administrator has no access to the identity provider mappers, nor to the realm roles
        assertThrows(ForbiddenException.class, () -> realmAdminClient.realm(realm.getName()).identityProviders().get(IDP_ALIAS).getMappers());
        assertThrows(ForbiddenException.class, () -> realmAdminClient.realm(realm.getName()).identityProviders().get(IDP_ALIAS).getMapperById(mapperId));

        // update that does not contain the client ID
        ClientRepresentation partial = new ClientRepresentation();
        partial.setDescription("just a description");
        realmAdminClient.realm(realm.getName()).clients().get(myclient.getId()).update(partial);

        assertEquals("just a description", realm.admin().clients().get(myclient.getId()).toRepresentation().getDescription());
        assertEquals(CLIENT_ID, realm.admin().clients().get(myclient.getId()).toRepresentation().getClientId());
        assertEquals(CLIENT_ID + "." + ROLE_NAME, getMapperRole(mapperId));
        assertEquals(SIBLING_CLIENT_ID + "." + ROLE_NAME, getMapperRole(siblingMapperId));
    }

    @Test
    public void updateWithUnchangedClientIdDoesNotRewriteMapper() {
        grantManageOnMyClient();

        ClientRepresentation rep = realm.admin().clients().get(myclient.getId()).toRepresentation();
        rep.setDescription("just a description");
        realmAdminClient.realm(realm.getName()).clients().get(myclient.getId()).update(rep);

        assertEquals(CLIENT_ID + "." + ROLE_NAME, getMapperRole(mapperId));
        assertEquals(SIBLING_CLIENT_ID + "." + ROLE_NAME, getMapperRole(siblingMapperId));
    }

    @Test
    public void changedClientIdRewritesMapper() {
        grantManageOnMyClient();

        ClientRepresentation rep = realm.admin().clients().get(myclient.getId()).toRepresentation();
        rep.setClientId("renamed");
        realmAdminClient.realm(realm.getName()).clients().get(myclient.getId()).update(rep);

        assertEquals("renamed." + ROLE_NAME, getMapperRole(mapperId));
    }

    @Test
    public void changedClientIdDoesNotRewriteMapperOfClientWithSamePrefix() {
        ClientResource clientResource = realm.admin().clients().get(myclient.getId());
        ClientRepresentation rep = clientResource.toRepresentation();
        rep.setClientId("renamed");
        clientResource.update(rep);

        assertEquals("renamed." + ROLE_NAME, getMapperRole(mapperId));
        // the mapper refers to the role of the client "myclient.sub", which was not renamed
        assertEquals(SIBLING_CLIENT_ID + "." + ROLE_NAME, getMapperRole(siblingMapperId));
    }

    @Test
    public void changedClientIdKeepsRoleNameContainingDots() {
        String dottedRole = "my.dotted.role";
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(dottedRole, null, false));
        String dottedMapperId = createMapper("dotted-role-mapper", CLIENT_ID + "." + dottedRole);

        ClientResource clientResource = realm.admin().clients().get(myclient.getId());
        ClientRepresentation rep = clientResource.toRepresentation();
        rep.setClientId("renamed");
        clientResource.update(rep);

        assertEquals("renamed." + dottedRole, getMapperRole(dottedMapperId));
    }

    @Test
    public void renamedRoleWithWildcardCharacterDoesNotRewriteOtherMappers() {
        // the mapper searches treat a trailing '*' as wildcard, the role name must be matched literally
        String wildcardRole = "adm*";
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(wildcardRole, null, false));
        String wildcardMapperId = createMapper("wildcard-role-mapper", CLIENT_ID + "." + wildcardRole);

        RoleRepresentation role = realm.admin().clients().get(myclient.getId()).roles().get(wildcardRole).toRepresentation();
        role.setName("renamed-role");
        realm.admin().clients().get(myclient.getId()).roles().get(wildcardRole).update(role);

        assertEquals(CLIENT_ID + ".renamed-role", getMapperRole(wildcardMapperId));
        // refers to the role "admin" of the same client, which does not match the literal name "adm*"
        assertEquals(CLIENT_ID + "." + ROLE_NAME, getMapperRole(mapperId));
    }

    @Test
    public void renamedGroupWithWildcardCharacterDoesNotRewriteOtherMappers() {
        // the mapper searches treat a trailing '*' as wildcard, the group path must be matched literally
        String wildcardGroupId = createGroup("grp*").getId();
        createGroup("grpother");
        String wildcardMapperId = createGroupMapper("wildcard-group-mapper", "/grp*");
        String otherMapperId = createGroupMapper("other-group-mapper", "/grpother");

        GroupRepresentation rep = realm.admin().groups().group(wildcardGroupId).toRepresentation();
        rep.setName("renamed-group");
        realm.admin().groups().group(wildcardGroupId).update(rep);

        assertEquals("/renamed-group", getMapperConfig(wildcardMapperId, "group"));
        assertEquals("/grpother", getMapperConfig(otherMapperId, "group"));
    }

    @Test
    public void changedClientIdIsRejectedIfMapperWouldReferToRoleOfAnotherClient() {
        // "myclient.other.admin" becomes "renamed.other.admin", which resolves to the role "admin" of the client "renamed.other"
        String ambiguousRole = "other." + ROLE_NAME;
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(ambiguousRole, null, false));
        String ambiguousMapperId = createMapper("ambiguous-role-mapper", CLIENT_ID + "." + ambiguousRole);
        createClientWithRole("renamed.other", ROLE_NAME);

        ClientResource clientResource = realm.admin().clients().get(myclient.getId());
        ClientRepresentation rep = clientResource.toRepresentation();
        rep.setClientId("renamed");
        assertThrows(BadRequestException.class, () -> clientResource.update(rep));

        assertEquals(CLIENT_ID, clientResource.toRepresentation().getClientId());
        assertEquals(CLIENT_ID + "." + ambiguousRole, getMapperRole(ambiguousMapperId));
        assertEquals(CLIENT_ID + "." + ROLE_NAME, getMapperRole(mapperId));
    }

    @Test
    public void renamedRoleDoesNotRewriteMapperOfSiblingClientWithAmbiguousReference() {
        // "myclient.sub.admin" is the role "sub.admin" of "myclient", but it is resolved to the role "admin" of "myclient.sub"
        String dottedRole = "sub." + ROLE_NAME;
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(dottedRole, null, false));

        RoleRepresentation role = realm.admin().clients().get(myclient.getId()).roles().get(dottedRole).toRepresentation();
        role.setName("sub.renamed");
        realm.admin().clients().get(myclient.getId()).roles().get(dottedRole).update(role);

        assertEquals(SIBLING_CLIENT_ID + "." + ROLE_NAME, getMapperRole(siblingMapperId));
    }

    @Test
    public void renamedRoleIsRejectedIfMapperWouldReferToRoleOfAnotherClient() {
        String roleName = "plain";
        realm.admin().clients().get(myclient.getId()).roles().create(new RoleRepresentation(roleName, null, false));
        String plainMapperId = createMapper("plain-role-mapper", CLIENT_ID + "." + roleName);

        // "myclient.sub.renamed" would resolve to the role "renamed" of the client "myclient.sub"
        String siblingId = realm.admin().clients().findByClientId(SIBLING_CLIENT_ID).get(0).getId();
        realm.admin().clients().get(siblingId).roles().create(new RoleRepresentation("renamed", null, false));

        RoleRepresentation role = realm.admin().clients().get(myclient.getId()).roles().get(roleName).toRepresentation();
        role.setName("sub.renamed");
        assertThrows(BadRequestException.class,
                () -> realm.admin().clients().get(myclient.getId()).roles().get(roleName).update(role));

        assertEquals(roleName, realm.admin().clients().get(myclient.getId()).roles().get(roleName).toRepresentation().getName());
        assertEquals(CLIENT_ID + "." + roleName, getMapperRole(plainMapperId));
    }

    private void createClientWithRole(String clientId, String roleName) {
        String id;
        try (Response response = realm.admin().clients().create(ClientBuilder.create(clientId).build())) {
            id = ApiUtil.getCreatedId(response);
        }
        realm.admin().clients().get(id).roles().create(new RoleRepresentation(roleName, null, false));
    }

    private String createGroupMapper(String name, String group) {
        IdentityProviderMapperRepresentation mapper = new IdentityProviderMapperRepresentation();
        mapper.setIdentityProviderAlias(IDP_ALIAS);
        mapper.setName(name);
        mapper.setIdentityProviderMapper("oidc-hardcoded-group-idp-mapper");
        Map<String, String> config = new HashMap<>();
        config.put("group", group);
        config.put(IdentityProviderMapperModel.SYNC_MODE, IdentityProviderMapperSyncMode.FORCE.toString());
        mapper.setConfig(config);
        try (Response response = realm.admin().identityProviders().get(IDP_ALIAS).addMapper(mapper)) {
            return ApiUtil.getCreatedId(response);
        }
    }

    private void grantManageOnMyClient() {
        UserRepresentation myadmin = realm.admin().users().search("myadmin").get(0);
        UserPolicyRepresentation policy = createUserPolicy(realm, adminPermissionsClient, "Only My Admin User Policy", myadmin.getId());
        createPermission(adminPermissionsClient, myclient.getId(), CLIENTS.getType(), Set.of(VIEW, MANAGE), policy);
    }

    private String createMapper(String name, String role) {
        IdentityProviderMapperRepresentation mapper = new IdentityProviderMapperRepresentation();
        mapper.setIdentityProviderAlias(IDP_ALIAS);
        mapper.setName(name);
        mapper.setIdentityProviderMapper("oidc-hardcoded-role-idp-mapper");
        Map<String, String> config = new HashMap<>();
        config.put("role", role);
        config.put(IdentityProviderMapperModel.SYNC_MODE, IdentityProviderMapperSyncMode.FORCE.toString());
        mapper.setConfig(config);
        try (Response response = realm.admin().identityProviders().get(IDP_ALIAS).addMapper(mapper)) {
            return ApiUtil.getCreatedId(response);
        }
    }

    private String getMapperRole(String id) {
        return getMapperConfig(id, "role");
    }

    private String getMapperConfig(String id, String key) {
        return realm.admin().identityProviders().get(IDP_ALIAS).getMapperById(id).getConfig().get(key);
    }
}
