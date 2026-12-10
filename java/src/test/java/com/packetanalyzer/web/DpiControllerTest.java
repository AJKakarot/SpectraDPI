package com.packetanalyzer.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class DpiControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void healthRuleAnalyzeAndDownloadEndpointsWorkEndToEnd() throws Exception {
        mockMvc.perform(delete("/api/rules/all"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"))
                .andExpect(jsonPath("$.sampleAvailable").value(true));

        mockMvc.perform(post("/api/rules")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"app\",\"value\":\"YouTube\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.blockedApps[0]").value("YouTube"));

        MvcResult analyzeResult = mockMvc.perform(post("/api/analyze/sample")
                        .param("lbs", "2")
                        .param("fps", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalPackets").value(77))
                .andExpect(jsonPath("$.forwardedPackets").value(76))
                .andExpect(jsonPath("$.droppedPackets").value(1))
                .andReturn();

        JsonNode json = objectMapper.readTree(analyzeResult.getResponse().getContentAsString());
        String jobId = json.get("jobId").asText();

        MvcResult downloadResult = mockMvc.perform(get("/api/jobs/" + jobId + "/output.pcap"))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pcapBytes = downloadResult.getResponse().getContentAsByteArray();
        assertTrue(pcapBytes.length > 24);
        assertEquals((byte) 0xd4, pcapBytes[0]);
        assertEquals((byte) 0xc3, pcapBytes[1]);

        mockMvc.perform(delete("/api/rules/all"))
                .andExpect(status().isOk());
    }
}
