// scanner.js - Gestion spécifique des scans

class SecurityScanner {
    constructor() {
        this.currentScanId = null;
        this.progressInterval = null;
    }

    // Démarrer un nouveau scan
    async startScan(scanData) {
        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(scanData)
            });

            const result = await response.json();

            if (result.error) {
                throw new Error(result.error);
            }

            this.currentScanId = result.scan_id;
            this.startProgressTracking();
            
            return result;
        } catch (error) {
            console.error('Error starting scan:', error);
            throw error;
        }
    }

    // Suivre la progression du scan
    startProgressTracking() {
        this.progressInterval = setInterval(async () => {
            try {
                const status = await this.getScanStatus(this.currentScanId);
                this.updateProgressUI(status);
                
                if (status.status === 'completed' || status.status === 'error') {
                    this.stopProgressTracking();
                    if (status.status === 'completed') {
                        await this.showResults();
                    } else {
                        this.showError(status.error_message);
                    }
                }
            } catch (error) {
                console.error('Error checking status:', error);
            }
        }, 2000);
    }

    // Arrêter le suivi de progression
    stopProgressTracking() {
        if (this.progressInterval) {
            clearInterval(this.progressInterval);
            this.progressInterval = null;
        }
    }

    // Obtenir le statut d'un scan
    async getScanStatus(scanId) {
        const response = await fetch(`/api/scan/${scanId}/status`);
        return await response.json();
    }

    // Obtenir le rapport d'un scan
    async getScanReport(scanId) {
        const response = await fetch(`/api/scan/${scanId}/report`);
        return await response.json();
    }

    // Mettre à jour l'interface de progression
    updateProgressUI(status) {
        const progress = status.progress || 0;
        
        // Mettre à jour la barre de progression
        const progressBar = document.getElementById('progressBar');
        const progressText = document.getElementById('progressText');
        
        if (progressBar) {
            progressBar.style.width = progress + '%';
        }
        if (progressText) {
            progressText.textContent = progress + '%';
        }

        // Mettre à jour les détails du scan
        const scanDetails = document.getElementById('scanDetails');
        if (scanDetails) {
            scanDetails.innerHTML = `
                <p><strong>Cible:</strong> ${status.target}</p>
                <p><strong>Type:</strong> ${status.scan_type}</p>
                <p><strong>Statut:</strong> ${status.status}</p>
                ${status.start_time ? `<p><strong>Début:</strong> ${formatDate(status.start_time)}</p>` : ''}
            `;
        }
    }

    // Afficher les résultats du scan
    async showResults() {
        try {
            const report = await this.getScanReport(this.currentScanId);
            this.displayResults(report);
        } catch (error) {
            console.error('Error loading report:', error);
            this.showError('Erreur lors du chargement du rapport');
        }
    }

    // Afficher les résultats dans l'interface
    displayResults(report) {
        const summary = report.summary || {};
        const vulnerabilities = report.vulnerabilities || {};
        
        let resultsHTML = this.generateSummaryHTML(summary);
        resultsHTML += this.generateVulnerabilitiesHTML(vulnerabilities);
        
        const resultsContent = document.getElementById('resultsContent');
        if (resultsContent) {
            resultsContent.innerHTML = resultsHTML;
        }

        // Afficher la section des résultats
        const resultsSection = document.getElementById('resultsSection');
        if (resultsSection) {
            resultsSection.style.display = 'block';
        }
    }

    // Générer le HTML du résumé
    generateSummaryHTML(summary) {
        return `
            <div class="results-summary">
                <h4>Résumé du Scan</h4>
                <div class="summary-grid">
                    <div class="summary-item">
                        <span class="summary-label">Niveau de Risque:</span>
                        <span class="risk-level ${summary.risk_level?.toLowerCase()}">${summary.risk_level || 'N/A'}</span>
                    </div>
                    <div class="summary-item">
                        <span class="summary-label">URLs Découvertes:</span>
                        <span>${summary.urls_discovered || 0}</span>
                    </div>
                    <div class="summary-item">
                        <span class="summary-label">URLs Testées:</span>
                        <span>${summary.urls_tested || 0}</span>
                    </div>
                    <div class="summary-item">
                        <span class="summary-label">Vulnérabilités Total:</span>
                        <span>${summary.total_vulnerabilities || 0}</span>
                    </div>
                </div>
            </div>
        `;
    }

    // Générer le HTML des vulnérabilités
    generateVulnerabilitiesHTML(vulnerabilities) {
        let html = '';
        
        for (const [severity, vulns] of Object.entries(vulnerabilities)) {
            if (vulns.length > 0) {
                html += `
                    <div class="vulnerability-category ${severity}">
                        <h5>${severity.toUpperCase()} (${vulns.length})</h5>
                        <div class="vuln-list">
                `;
                
                vulns.forEach(vuln => {
                    html += this.generateVulnerabilityHTML(vuln);
                });
                
                html += `</div></div>`;
            }
        }
        
        return html;
    }

    // Générer le HTML d'une vulnérabilité individuelle
    generateVulnerabilityHTML(vuln) {
        return `
            <div class="vuln-item">
                <div class="vuln-header">
                    <span class="vuln-type">${vuln.type}</span>
                    <span class="vuln-severity ${vuln.severity}">${vuln.severity}</span>
                </div>
                <div class="vuln-details">
                    <p><strong>URL:</strong> ${vuln.url}</p>
                    <p><strong>Description:</strong> ${vuln.description}</p>
                    ${vuln.parameter ? `<p><strong>Paramètre:</strong> ${vuln.parameter}</p>` : ''}
                    ${vuln.payload ? `<p><strong>Payload:</strong> <code>${vuln.payload}</code></p>` : ''}
                    <p><strong>Evidence:</strong> ${vuln.evidence}</p>
                    ${vuln.recommendation ? `<p><strong>Recommandation:</strong> ${vuln.recommendation}</p>` : ''}
                </div>
            </div>
        `;
    }

    // Afficher une erreur
    showError(message) {
        showAlert(message, 'error');
    }

    // Télécharger un rapport
    downloadReport(scanId) {
        window.open(`/api/scan/${scanId}/download`, '_blank');
    }

    // Supprimer un scan
    async deleteScan(scanId) {
        if (confirm('Êtes-vous sûr de vouloir supprimer ce scan ?')) {
            try {
                const response = await fetch(`/api/scan/${scanId}/delete`, {
                    method: 'DELETE'
                });
                
                const result = await response.json();
                
                if (result.error) {
                    throw new Error(result.error);
                }
                
                showAlert('Scan supprimé avec succès', 'success');
                return true;
            } catch (error) {
                console.error('Error deleting scan:', error);
                showAlert('Erreur lors de la suppression du scan', 'error');
                return false;
            }
        }
        return false;
    }
}

// Initialiser le scanner global
const scanner = new SecurityScanner();

// Exposer les fonctions globales
window.startScan = function() {
    const form = document.getElementById('scanForm');
    const formData = new FormData(form);
    
    const scanData = {
        target: formData.get('target'),
        scan_type: formData.get('scan_type'),
        max_depth: parseInt(formData.get('max_depth')),
        max_threads: parseInt(formData.get('max_threads'))
    };

    // Validation
    if (!scanData.target) {
        showAlert('Veuillez entrer une URL cible', 'error');
        return;
    }

    if (!isValidUrl(scanData.target)) {
        showAlert('Veuillez entrer une URL valide', 'error');
        return;
    }

    // Afficher la progression
    document.getElementById('progressSection').style.display = 'block';
    document.getElementById('resultsSection').style.display = 'none';

    // Démarrer le scan
    scanner.startScan(scanData).catch(error => {
        showAlert('Erreur: ' + error.message, 'error');
    });
};

window.resetScanForm = function() {
    document.getElementById('scanForm').reset();
    document.getElementById('progressSection').style.display = 'none';
    document.getElementById('resultsSection').style.display = 'none';
    scanner.stopProgressTracking();
};

// Helper functions
function formatDate(dateString) {
    if (!dateString) return 'N/A';
    const date = new Date(dateString);
    return date.toLocaleDateString('fr-FR', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function isValidUrl(string) {
    try {
        new URL(string);
        return true;
    } catch (_) {
        return false;
    }
}

function showAlert(message, type = 'info') {
    const alert = document.createElement('div');
    alert.className = `alert alert-${type}`;
    alert.innerHTML = `
        <span>${message}</span>
        <button class="close" onclick="this.parentElement.remove()">&times;</button>
    `;
    
    document.body.insertBefore(alert, document.body.firstChild);
    
    setTimeout(() => {
        if (alert.parentElement) {
            alert.remove();
        }
    }, 5000);
}